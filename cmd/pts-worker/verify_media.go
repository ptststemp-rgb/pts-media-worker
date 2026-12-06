package main

import (
	"context"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"ptslibrary/internal/media"
)

func verifyOutput(ctx context.Context, path string, input media.Probe, video media.ProbeStream, audio []media.AudioStream, limit int64) error {
	if err := checkFastStart(path, limit); err != nil {
		return err
	}
	output, err := runProbe(ctx, path)
	if err != nil {
		return err
	}
	duration := number(output.Format.Duration)
	original := number(input.Format.Duration)
	if !finitePositive(duration) || !finitePositive(original) || math.Abs(original-duration) > 0.30+original*0.00005 {
		return errors.New("output duration does not match the source")
	}
	if len(output.Streams) != len(audio)+1 || !validOutputVideo(video, output.Streams[0], duration) {
		return errors.New("output must contain one H.264 main video with compatible size, aspect and frame rate")
	}
	for i, wanted := range audio {
		if !validOutputAudio(output.Streams[i+1], wanted) {
			return errors.New("output audio language, format or bitrate did not match the selection")
		}
		for _, source := range input.Streams {
			if source.Index == wanted.Index && !compatibleTimeline(video, source, output.Streams[0], output.Streams[i+1]) {
				return errors.New("output audio timing does not match the source")
			}
		}
	}
	return verifySeekAndDecode(ctx, path, duration)
}

func validOutputVideo(input, output media.ProbeStream, duration float64) bool {
	if output.CodecType != "video" || output.CodecName != "h264" || output.Disposition.AttachedPicture != 0 ||
		output.PixelFormat != "yuv420p" || output.Width <= 0 || output.Height <= 0 ||
		output.Width%2 != 0 || output.Height%2 != 0 || output.Height > 540 {
		return false
	}
	width, height := input.Width, input.Height
	sar := ratio(input.SampleAspectRatio, ":")
	if !finitePositive(sar) {
		sar = 1
	}
	for _, data := range input.SideData {
		if data.Rotation%180 != 0 {
			width, height = height, width
			sar = 1 / sar
			break
		}
	}
	if output.Width > width || output.Height > height {
		return false
	}
	outputSAR := ratio(output.SampleAspectRatio, ":")
	if !finitePositive(outputSAR) {
		outputSAR = 1
	}
	aspect := float64(width) * sar / float64(height)
	actual := float64(output.Width) * outputSAR / float64(output.Height)
	if !finitePositive(aspect) || math.Abs(actual/aspect-1) > 0.02 {
		return false
	}
	sourceRate, outputRate := ratio(input.AverageFrameRate, "/"), ratio(output.AverageFrameRate, "/")
	return !finitePositive(sourceRate) || (finitePositive(outputRate) && math.Abs(outputRate-sourceRate) <= sourceRate*0.02+1/duration)
}

func validOutputAudio(output media.ProbeStream, wanted media.AudioStream) bool {
	rate := number(output.BitRate)
	target := media.AudioBitrate(wanted.BitRate)
	// AAC may undershoot on simple audio; allow realistic VBR overshoot but
	// verify the measured average rather than assuming the CLI target was met.
	return output.CodecType == "audio" && output.CodecName == "aac" && output.Channels == 2 &&
		output.LanguageCode() == wanted.Code && target > 0 && finitePositive(rate) &&
		rate <= min(float64(target)*1.25+8_000, 196_000*1.25+8_000)
}

func compatibleTimeline(inputVideo, inputAudio, outputVideo, outputAudio media.ProbeStream) bool {
	starts := []string{inputVideo.Start, inputAudio.Start, outputVideo.Start, outputAudio.Start}
	var timecodes [4]float64
	for i, start := range starts {
		value, err := strconv.ParseFloat(start, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return true // Containers need not expose per-stream start timestamps.
		}
		timecodes[i] = value
	}
	originalOffset := timecodes[1] - timecodes[0]
	outputOffset := timecodes[3] - timecodes[2]
	return math.Abs(originalOffset-outputOffset) <= 0.20
}

func checkFastStart(path string, limit int64) error {
	file, err := os.Open(path)
	if err != nil {
		return errors.New("encoded output is missing")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() <= 0 || info.Size() > limit {
		return errors.New("encoded output has an invalid size")
	}
	moov, mdat := false, false
	for offset, boxes := int64(0), 0; offset < info.Size(); boxes++ {
		var head [16]byte
		if boxes >= 64 {
			return errors.New("unexpected number of MP4 boxes")
		}
		if _, err := file.ReadAt(head[:8], offset); err != nil {
			return errors.New("truncated MP4 header")
		}
		size, header := int64(binary.BigEndian.Uint32(head[:4])), int64(8)
		if size == 1 {
			if _, err := file.ReadAt(head[8:], offset+8); err != nil {
				return errors.New("truncated extended MP4 header")
			}
			size, header = int64(binary.BigEndian.Uint64(head[8:])), 16
		}
		if size < header || size > info.Size()-offset {
			return errors.New("invalid MP4 box length")
		}
		kind := string(head[4:8])
		if offset == 0 && kind != "ftyp" {
			return errors.New("encoded output is not an MP4 file")
		}
		if kind == "moov" {
			moov = true
		}
		if kind == "mdat" {
			if !moov {
				return errors.New("MP4 index is not before the media payload")
			}
			mdat = true
		}
		offset += size
	}
	if !moov || !mdat {
		return errors.New("MP4 output is missing index or media")
	}
	return nil
}

func verifySeekAndDecode(ctx context.Context, path string, duration float64) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, offset := range []float64{0, duration * 0.50, duration * 0.90} {
		args := []string{"-v", "error", "-xerror", "-nostdin", "-abort_on", "empty_output",
			"-ss", strconv.FormatFloat(offset, 'f', 6, 64)}
		args = append(args, media.LocalMediaArgs()...)
		args = append(args, "-i", path, "-map", "0:v:0", "-map", "0:a", "-t", "0.12", "-f", "null", "-")
		if err := mediaCommand(ctx, "ffmpeg", args...).Run(); err != nil {
			return errors.New("could not decode encoded media after seeking")
		}
	}
	return nil
}

func number(raw string) float64 {
	value, _ := strconv.ParseFloat(raw, 64)
	return value
}

func ratio(raw, separator string) float64 {
	num, denom, ok := strings.Cut(raw, separator)
	if !ok || !finitePositive(number(denom)) {
		return 0
	}
	return number(num) / number(denom)
}
