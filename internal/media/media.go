// Package media turns probe output into deterministic encoding decisions and
// safe library paths. It never invents an audio track that FFprobe did not
// report.
package media

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AudioStream is one detected audio track.
type AudioStream struct {
	Index    int    `json:"index"`
	Code     string `json:"code"`
	Language string `json:"language"`
	BitRate  int    `json:"bitRate"`
	Channels int    `json:"channels"`
	Codec    string `json:"codec"`
}

// Probe is the subset of FFprobe JSON the control plane trusts.
type Probe struct {
	Format struct {
		Duration string `json:"duration"`
		Size     string `json:"size"`
	} `json:"format"`
	Streams []ProbeStream `json:"streams"`
}

// ProbeStream holds file stream metadata; only FFprobe on the local input can
// supply global stream indexes for encoding.
type ProbeStream struct {
	Index             int    `json:"index"`
	CodecType         string `json:"codec_type"`
	CodecName         string `json:"codec_name"`
	BitRate           string `json:"bit_rate"`
	Channels          int    `json:"channels"`
	Width             int    `json:"width"`
	Height            int    `json:"height"`
	PixelFormat       string `json:"pix_fmt"`
	SampleAspectRatio string `json:"sample_aspect_ratio"`
	AverageFrameRate  string `json:"avg_frame_rate"`
	Start             string `json:"start_time"`
	Duration          string `json:"duration"`
	Disposition       struct {
		AttachedPicture int `json:"attached_pic"`
	} `json:"disposition"`
	SideData []struct {
		Rotation int `json:"rotation"`
	} `json:"side_data_list"`
	Tags struct {
		Language string `json:"language"`
	} `json:"tags"`
}

func (s ProbeStream) LanguageCode() string { return normalizeLanguage(s.Tags.Language) }

// Undetermined is used when a track has no usable language tag.
const Undetermined = "undetermined"

var languageNames = map[string]string{
	"eng": "English", "en": "English",
	"hin": "Hindi", "hi": "Hindi",
	"tam": "Tamil", "ta": "Tamil",
	"tel": "Telugu", "te": "Telugu",
	"kan": "Kannada", "kn": "Kannada",
	"mal": "Malayalam", "ml": "Malayalam",
	"ben": "Bengali", "bn": "Bengali",
	"mar": "Marathi", "mr": "Marathi",
	"guj": "Gujarati", "gu": "Gujarati",
	"pan": "Punjabi", "pa": "Punjabi",
	"urd": "Urdu", "ur": "Urdu",
	"ara": "Arabic", "ar": "Arabic",
	"spa": "Spanish", "es": "Spanish",
	"fra": "French", "fre": "French", "fr": "French",
	"deu": "German", "ger": "German", "de": "German",
	"jpn": "Japanese", "ja": "Japanese",
	"kor": "Korean", "ko": "Korean",
	"zho": "Chinese", "chi": "Chinese", "zh": "Chinese",
	"ita": "Italian", "it": "Italian",
	"por": "Portuguese", "pt": "Portuguese",
	"rus": "Russian", "ru": "Russian",
	"tur": "Turkish", "tr": "Turkish",
	"vie": "Vietnamese", "vi": "Vietnamese",
	"tha": "Thai", "th": "Thai",
	"ind": "Indonesian", "id": "Indonesian",
	"nld": "Dutch", "dut": "Dutch", "nl": "Dutch",
	"pol": "Polish", "pl": "Polish",
	"swe": "Swedish", "sv": "Swedish",
	"nor": "Norwegian", "no": "Norwegian",
	"dan": "Danish", "da": "Danish",
	"fin": "Finnish", "fi": "Finnish",
	"ell": "Greek", "gre": "Greek", "el": "Greek",
	"heb": "Hebrew", "he": "Hebrew",
	"ces": "Czech", "cze": "Czech", "cs": "Czech",
	"hun": "Hungarian", "hu": "Hungarian",
	"ron": "Romanian", "rum": "Romanian", "ro": "Romanian",
	"ukr": "Ukrainian", "uk": "Ukrainian",
	"fas": "Persian", "per": "Persian", "fa": "Persian",
	"msa": "Malay", "may": "Malay", "ms": "Malay",
	"fil": "Filipino", "tgl": "Tagalog",
}

// Languages returns the detected languages, deduplicated, with the highest
// bitrate stream per language and lowest index breaking ties.
func (p Probe) Languages() []AudioStream {
	best := map[string]AudioStream{}
	for _, stream := range p.Streams {
		if stream.CodecType != "audio" {
			continue
		}
		code := normalizeLanguage(stream.Tags.Language)
		bitrate, _ := strconv.Atoi(stream.BitRate)
		if bitrate < 0 {
			bitrate = 0
		}
		candidate := AudioStream{
			Index: stream.Index, Code: code, Language: displayLanguage(code),
			BitRate: bitrate, Channels: stream.Channels, Codec: stream.CodecName,
		}
		current, exists := best[code]
		if !exists || bitrate > current.BitRate || (bitrate == current.BitRate && candidate.Index < current.Index) {
			best[code] = candidate
		}
	}
	result := make([]AudioStream, 0, len(best))
	for _, stream := range best {
		result = append(result, stream)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].Code < result[j].Code })
	return result
}

func normalizeLanguage(tag string) string {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if i := strings.IndexAny(tag, "-_"); i > 0 {
		tag = tag[:i]
	}
	if canonical, ok := canonicalCodes[tag]; ok {
		tag = canonical
	}
	if _, ok := languageNames[tag]; !ok {
		return Undetermined
	}
	return tag
}

var canonicalCodes = map[string]string{
	"en": "eng", "hi": "hin", "ta": "tam", "te": "tel", "kn": "kan", "ml": "mal",
	"bn": "ben", "mr": "mar", "gu": "guj", "pa": "pan", "ur": "urd", "ar": "ara",
	"es": "spa", "fr": "fra", "de": "deu", "ja": "jpn", "ko": "kor", "zh": "zho",
	"it": "ita", "pt": "por", "ru": "rus", "tr": "tur", "vi": "vie", "th": "tha",
	"id": "ind", "nl": "nld", "pl": "pol", "sv": "swe", "no": "nor", "da": "dan",
	"fi": "fin", "el": "ell", "he": "heb", "cs": "ces", "hu": "hun", "ro": "ron",
	"uk": "ukr", "fa": "fas", "ms": "msa", "tl": "tgl",
	"fre": "fra", "ger": "deu", "chi": "zho", "rum": "ron", "per": "fas", "may": "msa",
}

func displayLanguage(code string) string {
	if name, ok := languageNames[code]; ok {
		return name
	}
	return "Undetermined"
}

// LanguageName maps a detected code to its English display name.
func LanguageName(code string) string { return displayLanguage(code) }

// LanguagesFromProbe returns the detected codes in stable order.
func LanguagesFromProbe(p Probe) []string {
	var codes []string
	for _, stream := range p.Languages() {
		codes = append(codes, stream.Code)
	}
	return codes
}

// ValidateSelection rejects unknown or empty selections and returns the
// canonical codes in deterministic order.
func ValidateSelection(detected []AudioStream, selected []string) ([]string, error) {
	if len(selected) == 0 {
		return nil, errors.New("select at least one audio language")
	}
	available := make(map[string]bool, len(detected))
	for _, stream := range detected {
		available[stream.Code] = true
	}
	seen := map[string]bool{}
	var codes []string
	for _, raw := range selected {
		code := normalizeLanguage(raw)
		if code == "" || !available[code] {
			return nil, fmt.Errorf("audio language %q was not detected", raw)
		}
		if !seen[code] {
			seen[code] = true
			codes = append(codes, code)
		}
	}
	sort.Strings(codes)
	return codes, nil
}

// SelectedStreams resolves the chosen language codes to their best streams.
func SelectedStreams(detected []AudioStream, codes []string) ([]AudioStream, error) {
	validated, err := ValidateSelection(detected, codes)
	if err != nil {
		return nil, err
	}
	byCode := map[string]AudioStream{}
	for _, stream := range detected {
		byCode[stream.Code] = stream
	}
	streams := make([]AudioStream, 0, len(validated))
	for _, code := range validated {
		streams = append(streams, byCode[code])
	}
	return streams, nil
}

// AudioBitrate is min(source bitrate, 196 kbps). An unknown source rate has
// no target until it is measured.
func AudioBitrate(source int) int {
	const cap = 196_000
	if source <= 0 {
		return 0
	}
	return min(source, cap)
}

// EncodeArgs builds the fixed H.264/AAC recipe.
func EncodeArgs(input, output string, video int, audio []AudioStream, maxBytes int64) []string {
	args := []string{"-hide_banner", "-nostdin", "-n", "-loglevel", "error", "-filter_threads", "1"}
	args = append(args, LocalMediaArgs()...)
	args = append(args, "-i", input, "-map", "0:"+strconv.Itoa(video))
	for _, stream := range audio {
		args = append(args, "-map", "0:"+strconv.Itoa(stream.Index))
	}
	args = append(args,
		"-c:v", "libx264", "-preset", "slow", "-crf", "26", "-threads:v", "2",
		"-vf", "scale=w='trunc(iw*min(1,540/ih)/2)*2':h='trunc(min(ih,540)/2)*2'",
		"-pix_fmt", "yuv420p", "-fps_mode", "passthrough", "-force_key_frames", "expr:gte(t,n_forced*4)",
		"-sn", "-dn", "-map_metadata", "-1", "-map_chapters", "-1",
		"-c:a", "aac", "-ac", "2",
	)
	for i, stream := range audio {
		index := strconv.Itoa(i)
		args = append(args, "-b:a:"+index, strconv.Itoa(AudioBitrate(stream.BitRate)),
			"-metadata:s:a:"+index, "language="+stream.Code)
	}
	return append(args, "-fs", strconv.FormatInt(maxBytes, 10), "-movflags", "+faststart", output)
}

// LocalMediaArgs restricts FFmpeg to single-file container demuxers. In
// particular, playlists and manifests cannot open additional media inputs.
func LocalMediaArgs() []string {
	return []string{"-max_alloc", "67108864", "-threads", "2", "-protocol_whitelist", "file",
		"-format_whitelist", "mov,mp4,m4a,3gp,3g2,mj2,matroska,webm,mpegts,mpeg,avi,asf,flv,ogg"}
}

// ProbeArgs is the read-only probe command.
func ProbeArgs(input string) []string {
	args := []string{"-v", "error", "-print_format", "json", "-show_format", "-show_streams"}
	return append(append(args, LocalMediaArgs()...), input)
}

// MovieDestination returns "Movies/Title (Year)/Title (Year).mp4".
func MovieDestination(title string, year int) (string, error) {
	base, err := cleanTitle(title, year)
	if err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s (%d)", base, year)
	return fmt.Sprintf("Movies/%s/%s.mp4", name, name), nil
}

// EpisodeDestination returns "series/Title (Year)/Season NN/Title - SxxExx.mp4".
func EpisodeDestination(title string, year, season, episode int) (string, error) {
	base, err := cleanTitle(title, year)
	if err != nil {
		return "", err
	}
	if season < 0 || season > 999 || episode < 0 || episode > 9999 {
		return "", errors.New("invalid season or episode number")
	}
	folder := fmt.Sprintf("%s (%d)", base, year)
	return fmt.Sprintf("series/%s/Season %02d/%s - S%02dE%02d.mp4", folder, season, base, season, episode), nil
}

// SeriesRoot returns the library folder for a series: "series/Title (Year)".
func SeriesRoot(title string, year int) (string, error) {
	base, err := cleanTitle(title, year)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("series/%s (%d)", base, year), nil
}

// OutputFileName is the unique upload name for one encoded file.
func OutputFileName(kind, title string, year, season, episode int) (string, error) {
	base, err := cleanTitle(title, year)
	if err != nil {
		return "", err
	}
	if kind == "movie" {
		return fmt.Sprintf("%s (%d).mp4", base, year), nil
	}
	if season < 0 || season > 999 || episode < 0 || episode > 9999 {
		return "", errors.New("invalid season or episode number")
	}
	return fmt.Sprintf("%s - S%02dE%02d.mp4", base, season, episode), nil
}

func cleanTitle(title string, year int) (string, error) {
	if year < 1870 || year > 2200 {
		return "", errors.New("invalid release year")
	}
	var builder strings.Builder
	space := false
	for _, r := range title {
		switch {
		case r == '/' || r == '\\' || r == 0 || unicode.IsControl(r):
			space = true
		case unicode.IsSpace(r):
			space = true
		default:
			if space && builder.Len() > 0 {
				builder.WriteByte(' ')
			}
			space = false
			builder.WriteRune(r)
		}
	}
	name := strings.Trim(builder.String(), " .")
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		return "", errors.New("title has no usable characters")
	}
	if len(name) > 120 {
		cut := 120
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = strings.TrimSpace(name[:cut])
	}
	return name, nil
}
