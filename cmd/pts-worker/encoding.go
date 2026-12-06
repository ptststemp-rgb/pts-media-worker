package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"ptslibrary/internal/media"
)

const maxEncodedBytes = 8 << 30

func (w *worker) encodeEpisode(ctx context.Context, job *config, entry episode, input, output, tag string) error {
	if err := w.event(ctx, job, "info", "Analyzing "+tag, "analyzing", entry.Season, entry.Episode); err != nil {
		return err
	}
	probe, err := runProbe(ctx, input)
	if err != nil {
		return err
	}
	video, err := mainVideo(probe)
	if err != nil {
		return err
	}
	audio, err := resolveFileAudio(ctx, input, probe, entry.Audio)
	if err != nil {
		return err
	}
	free, err := media.AvailableBytes(filepath.Dir(output))
	if err != nil || free <= scratchHeadroom {
		return errors.New("insufficient scratch space for encoding")
	}
	limit := min(int64(maxEncodedBytes), free-scratchHeadroom)
	total := int64(0)
	if duration := number(probe.Format.Duration); finitePositive(duration) && duration < 1<<31 {
		total = int64(duration * 1000)
	}
	if err := w.event(ctx, job, "info", "Encoding "+tag, "encoding", entry.Season, entry.Episode); err != nil {
		return err
	}
	report := func(done, total int64, rate float64) {
		w.progress(ctx, job, "encoding", entry.Season, entry.Episode, done, total, rate, "x")
	}
	if err := runEncode(ctx, input, output, video.Index, audio, limit, total, report); err != nil {
		return fmt.Errorf("encode failed for %s", tag)
	}
	if err := w.event(ctx, job, "info", "Verifying "+tag, "verifying", entry.Season, entry.Episode); err != nil {
		return err
	}
	return verifyOutput(ctx, output, probe, video, audio, limit)
}

func mainVideo(probe media.Probe) (media.ProbeStream, error) {
	for _, stream := range probe.Streams {
		if stream.CodecType == "video" && stream.Disposition.AttachedPicture == 0 &&
			stream.Width >= 2 && stream.Height >= 2 {
			return stream, nil
		}
	}
	return media.ProbeStream{}, errors.New("no main video stream was detected")
}

func resolveFileAudio(ctx context.Context, input string, probe media.Probe, selection []media.AudioStream) ([]media.AudioStream, error) {
	codes := make([]string, len(selection))
	for i, requested := range selection {
		codes[i] = requested.Code
	}
	codes, err := media.ValidateSelection(probe.Languages(), codes)
	if err != nil {
		return nil, errors.New("audio languages changed or are unavailable; verify the source")
	}
	if slices.Contains(codes, media.Undetermined) {
		return nil, errors.New("untagged audio requires manual review")
	}
	missing := make(map[int]struct{})
	for _, stream := range probe.Streams {
		rate, _ := strconv.Atoi(stream.BitRate)
		if stream.CodecType == "audio" && slices.Contains(codes, stream.LanguageCode()) && rate <= 0 {
			missing[stream.Index] = struct{}{}
		}
	}
	if len(missing) > 0 {
		rates, err := measureAudioBitrates(ctx, input, missing)
		if err != nil {
			return nil, errors.New("a selected audio bitrate could not be measured; review the source")
		}
		for i, stream := range probe.Streams {
			if rate, ok := rates[stream.Index]; ok {
				probe.Streams[i].BitRate = strconv.Itoa(rate)
			}
		}
	}
	return media.SelectedStreams(probe.Languages(), codes)
}

func mediaCommand(ctx context.Context, executable string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, executable, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=" + os.Getenv("PATH")}
	if libraries := os.Getenv("LD_LIBRARY_PATH"); libraries != "" {
		cmd.Env = append(cmd.Env, "LD_LIBRARY_PATH="+libraries)
	}
	cmd.Stderr = io.Discard
	return cmd
}

func runProbe(ctx context.Context, input string) (media.Probe, error) {
	var probe media.Probe
	err := probeJSON(ctx, media.ProbeArgs(input), 2<<20, func(decoder *json.Decoder) error {
		return decoder.Decode(&probe)
	})
	return probe, err
}

func probeJSON(ctx context.Context, args []string, limit int64, read func(*json.Decoder) error) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := mediaCommand(ctx, "ffprobe", args...)
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("could not read FFprobe output")
	}
	if err := cmd.Start(); err != nil {
		return errors.New("could not start FFprobe")
	}
	bounded := &io.LimitedReader{R: pipe, N: limit + 1}
	decoder := json.NewDecoder(bounded)
	err = read(decoder)
	if err == nil {
		var extra json.RawMessage
		if decoder.Decode(&extra) != io.EOF || bounded.N <= 0 {
			err = errors.New("FFprobe response was not a complete bounded result")
		}
	}
	if err != nil {
		cancel()
	}
	if waitErr := cmd.Wait(); waitErr != nil || err != nil {
		return errors.New("FFprobe could not inspect the complete media metadata")
	}
	return nil
}

type packetTotals struct {
	bytes    int64
	duration float64
	start    float64
	pending  bool
}

func measureAudioBitrates(ctx context.Context, input string, missing map[int]struct{}) (map[int]int, error) {
	args := append(media.LocalMediaArgs(), "-v", "error", "-select_streams", "a", "-show_packets",
		"-show_entries", "packet=stream_index,size,pts_time,duration_time", "-of", "json", input)
	totals := make(map[int]packetTotals, len(missing))
	err := probeJSON(ctx, args, 256<<20, func(decoder *json.Decoder) error {
		return readAudioPackets(decoder, missing, totals)
	})
	if err != nil {
		return nil, err
	}
	rates := make(map[int]int, len(missing))
	for index := range missing {
		total := totals[index]
		rate := math.Round(8 * float64(total.bytes) / total.duration)
		if total.pending || total.duration <= 0 || !finitePositive(rate) || rate > 100_000_000 {
			return nil, errors.New("audio packets did not establish a bitrate")
		}
		rates[index] = int(rate)
	}
	return rates, nil
}

func readAudioPackets(decoder *json.Decoder, missing map[int]struct{}, totals map[int]packetTotals) error {
	for _, expected := range []json.Token{json.Delim('{'), "packets", json.Delim('[')} {
		if token, err := decoder.Token(); err != nil || token != expected {
			return errors.New("missing FFprobe audio packet list")
		}
	}
	for decoder.More() {
		var packet struct {
			Index    int    `json:"stream_index"`
			Size     string `json:"size"`
			Duration string `json:"duration_time"`
			Start    string `json:"pts_time"`
		}
		if err := decoder.Decode(&packet); err != nil {
			return err
		}
		if _, ok := missing[packet.Index]; !ok {
			continue
		}
		size, _ := strconv.ParseInt(packet.Size, 10, 64)
		duration, _ := strconv.ParseFloat(packet.Duration, 64)
		start, startErr := strconv.ParseFloat(packet.Start, 64)
		total := totals[packet.Index]
		if size <= 0 || size > maxDownload-total.bytes {
			return errors.New("incomplete audio packet measurements")
		}
		hasStart := startErr == nil && !math.IsNaN(start) && !math.IsInf(start, 0)
		if total.pending {
			// Some containers omit duration for the first packet. The next
			// timestamp proves its length when it matches the local cadence.
			inferred := start - total.start
			if !hasStart || !finitePositive(duration) || inferred <= 0 ||
				math.Abs(inferred-duration) > 0.002+duration*0.15 {
				return errors.New("audio packet duration could not be established")
			}
			total.duration += inferred
		}
		total.bytes += size
		total.pending = !finitePositive(duration)
		if total.pending {
			if !hasStart {
				return errors.New("audio packet has no timing metadata")
			}
			total.start = start
		} else {
			total.duration += duration
		}
		totals[packet.Index] = total
	}
	for _, expected := range []json.Delim{']', '}'} {
		if token, err := decoder.Token(); err != nil || token != expected {
			return errors.New("truncated FFprobe audio packet list")
		}
	}
	return nil
}

type tailWriter struct {
	data []byte
}

// Write keeps only the newest 4 KiB so a failing FFmpeg run can explain why
// without retaining an unbounded log in memory.
func (w *tailWriter) Write(p []byte) (int, error) {
	if len(p) >= 4096 {
		w.data = append(w.data[:0], p[len(p)-4096:]...)
		return len(p), nil
	}
	if drop := len(w.data) + len(p) - 4096; drop > 0 {
		w.data = append(w.data[:0], w.data[drop:]...)
	}
	w.data = append(w.data, p...)
	return len(p), nil
}

func runEncode(ctx context.Context, input, output string, video int, audio []media.AudioStream, limit, totalMilliseconds int64, report func(done, total int64, rate float64)) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Hour)
	defer cancel()
	args := append([]string{"-progress", "pipe:1", "-nostats"}, media.EncodeArgs(input, output, video, audio, limit)...)
	cmd := mediaCommand(ctx, "ffmpeg", args...)
	stderr := &tailWriter{}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return errors.New("could not read FFmpeg progress")
	}
	if err := cmd.Start(); err != nil {
		return errors.New("could not start FFmpeg")
	}
	var done int64
	var speed float64
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		key, value, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		switch key {
		case "out_time_us", "out_time_ms":
			done = parseFFmpegTime(value)
		case "speed":
			speed = parseFFmpegSpeed(value)
		case "progress":
			if report != nil {
				report(done, totalMilliseconds, speed)
			}
		}
	}
	scanErr := scanner.Err()
	waitErr := cmd.Wait()
	if scanErr != nil || waitErr != nil {
		cause := errors.Join(scanErr, waitErr)
		if detail := strings.TrimSpace(string(stderr.data)); detail != "" {
			return fmt.Errorf("encode failed: %w: %s", cause, detail)
		}
		return fmt.Errorf("encode failed: %w", cause)
	}
	return nil
}

func finitePositive(value float64) bool {
	return value > 0 && !math.IsInf(value, 0)
}
