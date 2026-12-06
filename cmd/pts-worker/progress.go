package main

import (
	"context"
	"io"
	"strconv"
	"strings"
	"time"
)

const progressInterval = time.Second

type progressPacket struct {
	ID         string  `json:"id"`
	Generation int64   `json:"generation"`
	Stage      string  `json:"stage"`
	Season     int     `json:"season"`
	Episode    int     `json:"episode"`
	Done       int64   `json:"done"`
	Total      int64   `json:"total"`
	Rate       float64 `json:"rate"`
	RateUnit   string  `json:"rateUnit"`
}

// startProgress runs one best-effort sender for the worker's lifetime. The
// transfer path must never block on telemetry, so the reader only drops a
// packet into a one-slot mailbox; a full mailbox keeps the newest counters.
func (w *worker) startProgress(parent context.Context) func() {
	ctx, cancel := context.WithCancel(parent)
	channel := make(chan progressPacket, 1)
	w.progressCh = channel
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-ctx.Done():
				return
			case packet := <-channel:
				requestCtx, stop := context.WithTimeout(ctx, 3*time.Second)
				_ = w.postJSON(requestCtx, "/api/worker/progress", packet)
				stop()
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// progress sends one best-effort telemetry packet. Progress must never fail a
// job: the work itself is already fenced by events, uploads and completion.
func (w *worker) progress(ctx context.Context, job *config, stage string, season, episode int,
	done, total int64, rate float64, unit string) {
	if job == nil || stage == "" || done < 0 || total < 0 || rate < 0 {
		return
	}
	now := time.Now()
	w.progressMu.Lock()
	if w.progressStage == stage && now.Sub(w.progressAt) < progressInterval {
		w.progressMu.Unlock()
		return
	}
	w.progressStage = stage
	w.progressAt = now
	w.progressMu.Unlock()
	packet := progressPacket{
		ID: job.ID, Generation: job.Generation, Stage: stage,
		Season: season, Episode: episode,
		Done: done, Total: total, Rate: rate, RateUnit: unit,
	}
	if w.progressCh == nil {
		// Unit tests and probe-only paths have no sender; stay synchronous.
		requestCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		_ = w.postJSON(requestCtx, "/api/worker/progress", packet)
		return
	}
	select {
	case w.progressCh <- packet:
	default:
		select {
		case <-w.progressCh:
		default:
		}
		select {
		case w.progressCh <- packet:
		default:
		}
	}
}

// progressReader reports consumed bytes while a transfer is in flight. The
// callback feeds the same real counters the checkout used, so the queue never
// invents a total or a speed.
type progressReader struct {
	source  io.Reader
	done    int64
	total   int64
	started time.Time
	report  func(done, total int64, rate float64)
}

func newProgressReader(source io.Reader, total int64, report func(done, total int64, rate float64)) io.Reader {
	if report == nil {
		return source
	}
	return &progressReader{source: source, total: total, started: time.Now(), report: report}
}

func (r *progressReader) Read(buffer []byte) (int, error) {
	n, err := r.source.Read(buffer)
	if n > 0 {
		r.done += int64(n)
		elapsed := time.Since(r.started).Seconds()
		rate := 0.0
		if elapsed > 0 {
			rate = float64(r.done) / elapsed
		}
		r.report(r.done, r.total, rate)
	}
	return n, err
}

func parseFFmpegTime(value string) int64 {
	// FFmpeg's out_time_us and out_time_ms fields both hold microseconds.
	microseconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || microseconds < 0 {
		return 0
	}
	return microseconds / 1000
}

func parseFFmpegSpeed(value string) float64 {
	speed, err := strconv.ParseFloat(strings.TrimSuffix(strings.TrimSpace(value), "x"), 64)
	if err != nil || speed <= 0 {
		return 0
	}
	return speed
}
