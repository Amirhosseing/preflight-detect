package ingest

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Amirhosseing/preflight-detect/internal/normalize"
)

// File tailing is polling-based (no inotify/kqueue/ReadDirectoryChangesW).
// Each polled file is tracked by identity (os.SameFile: inode on Unix, file
// index on Windows), byte offset and a bounded partial-line buffer.
//
// Limits:
//   - initial content is skipped (tail -f semantics); only bytes appended
//     after startup are evaluated;
//   - at most DefaultTailMaxChunkBytes are read per file per poll and at most
//     DefaultTailMaxLines lines are evaluated per file per poll (the rest is
//     picked up on the next poll), so a fast writer cannot stall shutdown;
//   - a single line longer than DefaultTailMaxLineBytes is skipped with a
//     warning (bounded memory);
//   - rotation (new file identity at the same path) restarts at offset 0 of
//     the new file; truncation (size < offset) restarts at offset 0.

const (
	// DefaultTailInterval is the default polling interval for --tail files.
	DefaultTailInterval = time.Second
	// DefaultTailMaxChunkBytes caps bytes read per file per poll.
	DefaultTailMaxChunkBytes = 4 << 20
	// DefaultTailMaxLines caps lines evaluated per file per poll.
	DefaultTailMaxLines = 4096
	// DefaultTailMaxLineBytes caps a single line kept in memory.
	DefaultTailMaxLineBytes = 1 << 20
)

type tailState struct {
	path     string
	info     os.FileInfo
	offset   int64
	partial  []byte
	skipLine bool
	missing  bool
	lastErr  string
}

// runTailers polls every configured file until ctx is cancelled.
func (h *Handler) runTailers(ctx context.Context, cfg Config, stderr io.Writer) {
	interval := cfg.TailInterval
	if interval <= 0 {
		interval = DefaultTailInterval
	}
	states := make([]*tailState, 0, len(cfg.TailFiles))
	for _, raw := range cfg.TailFiles {
		path := filepath.Clean(strings.TrimSpace(raw))
		if path == "" || path == "." {
			continue
		}
		st := &tailState{path: path}
		if info, err := os.Stat(path); err == nil {
			if info.IsDir() {
				fmt.Fprintf(stderr, "preflight-detect: tail %s: is a directory, skipped\n", path)
				continue
			}
			st.info = info
			st.offset = info.Size()
		} else {
			st.missing = true
			st.lastErr = err.Error()
			fmt.Fprintf(stderr, "preflight-detect: tail %s: not present yet (%v); waiting for it to appear\n", path, err)
		}
		states = append(states, st)
		fmt.Fprintf(stderr, "preflight-detect: tailing %s from offset %d every %s (polling)\n", path, st.offset, interval)
	}
	if len(states) == 0 {
		return
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		for _, st := range states {
			if ctx.Err() != nil {
				return
			}
			h.pollTail(ctx, st, stderr)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (h *Handler) pollTail(ctx context.Context, st *tailState, stderr io.Writer) {
	info, err := os.Stat(st.path)
	if err != nil {
		if !st.missing || st.lastErr != err.Error() {
			fmt.Fprintf(stderr, "preflight-detect: tail %s: %v\n", st.path, err)
		}
		st.missing = true
		st.lastErr = err.Error()
		return
	}
	if st.missing {
		fmt.Fprintf(stderr, "preflight-detect: tail %s: file appeared; reading from offset 0\n", st.path)
		st.missing = false
		st.lastErr = ""
		st.info = nil
		st.offset = 0
		st.partial = nil
		st.skipLine = false
	}
	if info.IsDir() {
		return
	}
	switch {
	case st.info == nil:
		st.info = info
	case !os.SameFile(st.info, info):
		// Rotation: a different file now lives at the path. Finish any
		// complete buffered partial line from the old file first, then read
		// the new file from the start.
		h.flushPartial(st, stderr)
		fmt.Fprintf(stderr, "preflight-detect: tail %s: rotated (file identity changed); reading new file from offset 0\n", st.path)
		st.info = info
		st.offset = 0
	case info.Size() < st.offset:
		fmt.Fprintf(stderr, "preflight-detect: tail %s: truncated (size %d < offset %d); restarting at offset 0\n", st.path, info.Size(), st.offset)
		st.offset = 0
		st.partial = nil
		st.skipLine = false
	}
	if info.Size() == st.offset {
		return
	}
	chunk, rerr := readTailChunk(st.path, st.offset, info.Size())
	if rerr != nil {
		fmt.Fprintf(stderr, "preflight-detect: tail %s: %v\n", st.path, rerr)
		return
	}
	if len(chunk) == 0 {
		return
	}
	st.offset += int64(len(chunk))
	// readTailChunk has closed the file, so line evaluation (which may be
	// slow) never holds the file open. This keeps rotation/truncation by
	// other writers possible on Windows too.
	lines := h.consumeTailChunk(ctx, st, chunk, stderr)
	if lines >= DefaultTailMaxLines {
		// Remainder stays buffered and is evaluated on the next poll.
		return
	}
}

// readTailChunk opens path, seeks to offset, reads at most
// DefaultTailMaxChunkBytes or the bytes available up to size, and closes the
// file before returning. The file is never held open while lines are
// evaluated, minimizing the window in which another process rotating the file
// could collide with the reader (notably on Windows).
func readTailChunk(path string, offset, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek: %w", err)
	}
	toRead := size - offset
	if toRead <= 0 {
		return nil, nil
	}
	if toRead > DefaultTailMaxChunkBytes {
		toRead = DefaultTailMaxChunkBytes
	}
	chunk := make([]byte, toRead)
	n, rerr := io.ReadFull(f, chunk)
	if rerr != nil && !errors.Is(rerr, io.EOF) && !errors.Is(rerr, io.ErrUnexpectedEOF) {
		return nil, fmt.Errorf("read: %w", rerr)
	}
	return chunk[:n], nil
}

// consumeTailChunk splits chunk into complete lines, keeps any trailing
// partial line in st.partial (bounded), and evaluates up to
// DefaultTailMaxLines lines. If the line budget is exhausted, the unconsumed
// tail is pushed back into st.partial and the offset is rewound by the caller
// on the next poll via the partial buffer.
func (h *Handler) consumeTailChunk(ctx context.Context, st *tailState, chunk []byte, stderr io.Writer) int {
	processed := 0
	for len(chunk) > 0 {
		if processed >= DefaultTailMaxLines {
			// Stash the unread remainder so the next poll continues here
			// without re-reading the file. The partial buffer is bounded:
			// if it would overflow, drop the rest with a warning.
			if len(st.partial)+len(chunk) > DefaultTailMaxChunkBytes {
				fmt.Fprintf(stderr, "preflight-detect: tail %s: line budget exceeded with oversized remainder; dropping %d bytes\n", st.path, len(chunk))
				st.partial = nil
				st.skipLine = true
				return processed
			}
			st.partial = append(st.partial, chunk...)
			return processed
		}
		idx := bytes.IndexByte(chunk, '\n')
		var line []byte
		if idx < 0 {
			// No complete line yet: keep as partial (bounded).
			if !st.skipLine {
				if len(st.partial)+len(chunk) > DefaultTailMaxLineBytes {
					fmt.Fprintf(stderr, "preflight-detect: tail %s: line exceeds %d bytes; skipping it\n", st.path, DefaultTailMaxLineBytes)
					st.partial = nil
					st.skipLine = true
				} else {
					st.partial = append(st.partial, chunk...)
				}
			}
			return processed
		}
		line = chunk[:idx]
		chunk = chunk[idx+1:]
		if st.skipLine {
			st.skipLine = false
			st.partial = nil
			continue
		}
		if len(st.partial) > 0 {
			line = append(st.partial, line...)
			st.partial = nil
		}
		if len(line) > DefaultTailMaxLineBytes {
			fmt.Fprintf(stderr, "preflight-detect: tail %s: line exceeds %d bytes; skipping it\n", st.path, DefaultTailMaxLineBytes)
			continue
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		processed++
		h.evaluateTailLine(ctx, st.path, line, stderr)
	}
	return processed
}

// flushPartial evaluates a buffered partial line at rotation/EOF boundaries.
func (h *Handler) flushPartial(st *tailState, stderr io.Writer) {
	line := bytes.TrimSpace(st.partial)
	st.partial = nil
	if len(line) == 0 || st.skipLine {
		st.skipLine = false
		return
	}
	h.evaluateTailLine(context.Background(), st.path, line, stderr)
}

// evaluateTailLine normalizes one JSONL/OTLP-JSON line and runs it through
// the same bounded evaluation and persistence path as HTTP requests.
func (h *Handler) evaluateTailLine(ctx context.Context, path string, line []byte, stderr io.Writer) {
	if ctx.Err() != nil {
		return
	}
	opt := h.opt
	opt.Format = normalize.FormatAuto
	doc, err := normalize.ParseBytes(line, "tail://"+path, opt)
	if err != nil {
		fmt.Fprintf(stderr, "preflight-detect: tail %s: could not normalize line: %v\n", path, err)
		return
	}
	if len(doc.Events) == 0 {
		return
	}
	for _, ev := range doc.Events {
		if _, ok := ev["source.file"]; !ok {
			ev["source.file"] = path
		}
	}
	// Reuse the request evaluation path: assigns globally unique event IDs,
	// appends to the bounded stateful buffer, evaluates rules and persists
	// events/findings to --out-dir files.
	_, _, _ = h.process("tail", doc)
}
