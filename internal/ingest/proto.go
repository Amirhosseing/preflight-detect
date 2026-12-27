package ingest

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
)

// This file implements a minimal, dependency-free protobuf wire decoder for
// the OTLP trace, log and metric export subset used by the live receiver.
// It decodes binary OTLP/HTTP bodies (Content-Type: application/x-protobuf)
// into the same JSON-shaped maps that the OTLP JSON normalizer consumes.
//
// Decoding is bounded: every nested message, attribute list and string is
// capped by maxDepth / limits so a crafted body cannot cause unbounded work
// beyond the --max-body-bytes request cap.

const (
	protoWireVarint = 0
	protoWireI64    = 1
	protoWireBytes  = 2
	protoWireStart  = 3
	protoWireEnd    = 4
	protoWireI32    = 5

	// Limits for decoded protobuf bodies.
	protoMaxDepth      = 16
	protoMaxSpans      = 5000
	protoMaxLogs       = 5000
	protoMaxMetrics    = 5000
	protoMaxAttributes = 512
)

var errProtoTruncated = errors.New("protobuf: truncated message")

// ---------- low-level wire reader ----------

type protoReader struct {
	b   []byte
	pos int
}

func (r *protoReader) eof() bool { return r.pos >= len(r.b) }

func (r *protoReader) varint() (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 64; shift += 7 {
		if r.pos >= len(r.b) {
			return 0, errProtoTruncated
		}
		c := r.b[r.pos]
		r.pos++
		if shift == 63 && c > 1 {
			return 0, errors.New("protobuf: varint overflow")
		}
		v |= uint64(c&0x7f) << shift
		if c < 0x80 {
			return v, nil
		}
	}
	return 0, errors.New("protobuf: varint too long")
}

func (r *protoReader) fixed32() (uint32, error) {
	if r.pos+4 > len(r.b) {
		return 0, errProtoTruncated
	}
	v := binary.LittleEndian.Uint32(r.b[r.pos : r.pos+4])
	r.pos += 4
	return v, nil
}

func (r *protoReader) fixed64() (uint64, error) {
	if r.pos+8 > len(r.b) {
		return 0, errProtoTruncated
	}
	v := binary.LittleEndian.Uint64(r.b[r.pos : r.pos+8])
	r.pos += 8
	return v, nil
}

// bytes returns a subslice; the caller must not retain it beyond the request.
func (r *protoReader) bytes() ([]byte, error) {
	n, err := r.varint()
	if err != nil {
		return nil, err
	}
	if n > uint64(len(r.b)-r.pos) {
		return nil, errProtoTruncated
	}
	out := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return out, nil
}

// skip advances over a field of the given wire type.
func (r *protoReader) skip(wire uint64) error {
	switch wire {
	case protoWireVarint:
		_, err := r.varint()
		return err
	case protoWireI64:
		_, err := r.fixed64()
		return err
	case protoWireBytes:
		_, err := r.bytes()
		return err
	case protoWireI32:
		_, err := r.fixed32()
		return err
	default:
		return fmt.Errorf("protobuf: unsupported wire type %d", wire)
	}
}

// ---------- JSON-shaped OTLP model ----------

func otlpStringValue(s string) map[string]any {
	return map[string]any{"stringValue": s}
}

// decodeOTLPTracesProtobuf decodes an ExportTraceServiceRequest into the OTLP
// JSON shape {"resourceSpans": [...]} consumed by the normalizer.
func decodeOTLPTracesProtobuf(data []byte) (map[string]any, error) {
	resourceSpans := []any{}
	spans := 0
	err := walkFields(data, 0, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		rs, n, err := decodeResourceSpans(b, &spans)
		if err != nil {
			return false, err
		}
		if rs != nil {
			resourceSpans = append(resourceSpans, rs)
		}
		_ = n
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"resourceSpans": resourceSpans}, nil
}

func decodeResourceSpans(data []byte, spans *int) (map[string]any, int, error) {
	rs := map[string]any{}
	scopeSpans := []any{}
	added := 0
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if wire != protoWireBytes {
			return false, nil
		}
		switch field {
		case 1: // Resource
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			res, err := decodeResource(b)
			if err != nil {
				return false, err
			}
			rs["resource"] = res
			return true, nil
		case 2: // ScopeSpans
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			ss, n, err := decodeScopeSpans(b, spans)
			if err != nil {
				return false, err
			}
			if ss != nil {
				scopeSpans = append(scopeSpans, ss)
				added += n
			}
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, 0, err
	}
	rs["scopeSpans"] = scopeSpans
	return rs, added, nil
}

func decodeScopeSpans(data []byte, spans *int) (map[string]any, int, error) {
	ss := map[string]any{}
	list := []any{}
	added := 0
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 2 || wire != protoWireBytes {
			return false, nil
		}
		if *spans >= protoMaxSpans {
			return true, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		sp, err := decodeSpan(b)
		if err != nil {
			return false, err
		}
		list = append(list, sp)
		*spans = *spans + 1
		added++
		return true, nil
	})
	if err != nil {
		return nil, 0, err
	}
	ss["spans"] = list
	return ss, added, nil
}

func decodeSpan(data []byte) (map[string]any, error) {
	sp := map[string]any{}
	attrs := []any{}
	events := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 1: // trace_id bytes
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			sp["traceId"] = hex.EncodeToString(b)
			return true, nil
		case 2: // span_id bytes
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			sp["spanId"] = hex.EncodeToString(b)
			return true, nil
		case 5: // name string
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			sp["name"] = string(b)
			return true, nil
		case 7: // attributes
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			kv, err := decodeKeyValue(b, 2)
			if err != nil {
				return false, err
			}
			if len(attrs) < protoMaxAttributes {
				attrs = append(attrs, kv)
			}
			return true, nil
		case 9: // start_time_unix_nano fixed64
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			sp["startTimeUnixNano"] = strconv.FormatUint(v, 10)
			return true, nil
		case 10: // end_time_unix_nano fixed64
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			sp["endTimeUnixNano"] = strconv.FormatUint(v, 10)
			return true, nil
		case 11: // events
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			ev, err := decodeSpanEvent(b)
			if err != nil {
				return false, err
			}
			if len(events) < protoMaxAttributes {
				events = append(events, ev)
			}
			return true, nil
		case 15: // status
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			st, err := decodeStatus(b)
			if err != nil {
				return false, err
			}
			sp["status"] = st
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	sp["attributes"] = attrs
	if len(events) > 0 {
		sp["events"] = events
	}
	return sp, nil
}

func decodeSpanEvent(data []byte) (map[string]any, error) {
	ev := map[string]any{}
	attrs := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 1: // time_unix_nano fixed64
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			ev["timeUnixNano"] = strconv.FormatUint(v, 10)
			return true, nil
		case 2: // name
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			ev["name"] = string(b)
			return true, nil
		case 3: // attributes
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			kv, err := decodeKeyValue(b, 2)
			if err != nil {
				return false, err
			}
			if len(attrs) < protoMaxAttributes {
				attrs = append(attrs, kv)
			}
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	ev["attributes"] = attrs
	return ev, nil
}

func decodeStatus(data []byte) (map[string]any, error) {
	st := map[string]any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 2: // message
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			st["message"] = string(b)
			return true, nil
		case 3: // code enum
			if wire != protoWireVarint {
				return false, nil
			}
			v, err := r.varint()
			if err != nil {
				return false, err
			}
			st["code"] = strconv.FormatUint(v, 10)
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return st, nil
}

func decodeResource(data []byte) (map[string]any, error) {
	attrs := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		kv, err := decodeKeyValue(b, 2)
		if err != nil {
			return false, err
		}
		if len(attrs) < protoMaxAttributes {
			attrs = append(attrs, kv)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"attributes": attrs}, nil
}

// ---------- logs ----------

func decodeOTLPLogsProtobuf(data []byte) (map[string]any, error) {
	resourceLogs := []any{}
	logs := 0
	err := walkFields(data, 0, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		rl, err := decodeResourceLogs(b, &logs)
		if err != nil {
			return false, err
		}
		if rl != nil {
			resourceLogs = append(resourceLogs, rl)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"resourceLogs": resourceLogs}, nil
}

func decodeResourceLogs(data []byte, logs *int) (map[string]any, error) {
	rl := map[string]any{}
	scopeLogs := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if wire != protoWireBytes {
			return false, nil
		}
		switch field {
		case 1: // Resource
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			res, err := decodeResource(b)
			if err != nil {
				return false, err
			}
			rl["resource"] = res
			return true, nil
		case 2: // ScopeLogs
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			sl, err := decodeScopeLogs(b, logs)
			if err != nil {
				return false, err
			}
			if sl != nil {
				scopeLogs = append(scopeLogs, sl)
			}
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	rl["scopeLogs"] = scopeLogs
	return rl, nil
}

func decodeScopeLogs(data []byte, logs *int) (map[string]any, error) {
	sl := map[string]any{}
	list := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 2 || wire != protoWireBytes {
			return false, nil
		}
		if *logs >= protoMaxLogs {
			return true, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		lr, err := decodeLogRecord(b)
		if err != nil {
			return false, err
		}
		list = append(list, lr)
		*logs = *logs + 1
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	sl["logRecords"] = list
	return sl, nil
}

func decodeLogRecord(data []byte) (map[string]any, error) {
	rec := map[string]any{}
	attrs := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 1: // time_unix_nano fixed64
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			rec["timeUnixNano"] = strconv.FormatUint(v, 10)
			return true, nil
		case 5: // severity_text
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			rec["severityText"] = string(b)
			return true, nil
		case 6: // body AnyValue
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			val, err := decodeAnyValue(b, 2)
			if err != nil {
				return false, err
			}
			rec["body"] = val
			return true, nil
		case 9: // attributes
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			kv, err := decodeKeyValue(b, 2)
			if err != nil {
				return false, err
			}
			if len(attrs) < protoMaxAttributes {
				attrs = append(attrs, kv)
			}
			return true, nil
		case 11: // observed_time_unix_nano fixed64
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			rec["observedTimeUnixNano"] = strconv.FormatUint(v, 10)
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	rec["attributes"] = attrs
	return rec, nil
}

// ---------- shared KeyValue / AnyValue ----------

func decodeKeyValue(data []byte, depth int) (map[string]any, error) {
	if depth > protoMaxDepth {
		return nil, errors.New("protobuf: message nesting too deep")
	}
	kv := map[string]any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 1: // key
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			kv["key"] = string(b)
			return true, nil
		case 2: // value AnyValue
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			val, err := decodeAnyValue(b, 2)
			if err != nil {
				return false, err
			}
			kv["value"] = val
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return kv, nil
}

func decodeAnyValue(data []byte, depth int) (map[string]any, error) {
	if depth > protoMaxDepth {
		return nil, errors.New("protobuf: message nesting too deep")
	}
	out := map[string]any{}
	err := walkFields(data, depth, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 1: // string_value
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			out["stringValue"] = string(b)
			return true, nil
		case 2: // bool_value
			if wire != protoWireVarint {
				return false, nil
			}
			v, err := r.varint()
			if err != nil {
				return false, err
			}
			out["boolValue"] = v != 0
			return true, nil
		case 3: // int_value
			if wire != protoWireVarint {
				return false, nil
			}
			v, err := r.varint()
			if err != nil {
				return false, err
			}
			out["intValue"] = strconv.FormatInt(int64(v), 10)
			return true, nil
		case 4: // double_value
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			f := math.Float64frombits(v)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				out["doubleValue"] = "0"
			} else {
				out["doubleValue"] = f
			}
			return true, nil
		case 5: // array_value
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			vals := []any{}
			err = walkFields(b, 0, func(field int, wire uint64, r *protoReader) (bool, error) {
				if field != 1 || wire != protoWireBytes {
					return false, nil
				}
				item, err := r.bytes()
				if err != nil {
					return false, err
				}
				v, err := decodeAnyValue(item, depth+1)
				if err != nil {
					return false, err
				}
				if len(vals) < protoMaxAttributes {
					vals = append(vals, v)
				}
				return true, nil
			})
			if err != nil {
				return false, err
			}
			out["arrayValue"] = map[string]any{"values": vals}
			return true, nil
		case 6: // kvlist_value
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			vals := []any{}
			err = walkFields(b, 0, func(field int, wire uint64, r *protoReader) (bool, error) {
				if field != 1 || wire != protoWireBytes {
					return false, nil
				}
				item, err := r.bytes()
				if err != nil {
					return false, err
				}
				kv, err := decodeKeyValue(item, depth+1)
				if err != nil {
					return false, err
				}
				if len(vals) < protoMaxAttributes {
					vals = append(vals, kv)
				}
				return true, nil
			})
			if err != nil {
				return false, err
			}
			out["kvlistValue"] = map[string]any{"values": vals}
			return true, nil
		case 7: // bytes_value
			if wire != protoWireBytes {
				return false, nil
			}
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			out["bytesValue"] = base64.StdEncoding.EncodeToString(b)
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

// walkFields iterates over the fields of a protobuf message. cb returns true
// when it consumed the field value itself; otherwise the value is skipped.
func walkFields(data []byte, depth int, cb func(field int, wire uint64, r *protoReader) (bool, error)) error {
	if depth > protoMaxDepth {
		return errors.New("protobuf: message nesting too deep")
	}
	r := &protoReader{b: data}
	for !r.eof() {
		key, err := r.varint()
		if err != nil {
			return err
		}
		field := int(key >> 3)
		wire := key & 7
		if field <= 0 {
			return errors.New("protobuf: invalid field number")
		}
		handled, err := cb(field, wire, r)
		if err != nil {
			return err
		}
		if !handled {
			if err := r.skip(wire); err != nil {
				return err
			}
		}
	}
	return nil
}

// ---------- metrics (minimal, not evaluated by rules) ----------

// decodeOTLPMetricsProtobuf decodes an ExportMetricsServiceRequest into a
// bounded summary: service names, metric names, data-point counts and any
// integer/double sums that look like tool invocation or error counters.
func decodeOTLPMetricsProtobuf(data []byte) (map[string]any, error) {
	resourceMetrics := []any{}
	points := 0
	err := walkFields(data, 0, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		rm, err := decodeResourceMetrics(b, &points)
		if err != nil {
			return false, err
		}
		if rm != nil {
			resourceMetrics = append(resourceMetrics, rm)
		}
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"resourceMetrics": resourceMetrics}, nil
}

func decodeResourceMetrics(data []byte, points *int) (map[string]any, error) {
	rm := map[string]any{}
	scopeMetrics := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if wire != protoWireBytes {
			return false, nil
		}
		switch field {
		case 1:
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			res, err := decodeResource(b)
			if err != nil {
				return false, err
			}
			rm["resource"] = res
			return true, nil
		case 2:
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			sm, err := decodeScopeMetrics(b, points)
			if err != nil {
				return false, err
			}
			scopeMetrics = append(scopeMetrics, sm)
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	rm["scopeMetrics"] = scopeMetrics
	return rm, nil
}

func decodeScopeMetrics(data []byte, points *int) (map[string]any, error) {
	sm := map[string]any{}
	metrics := []any{}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 2 || wire != protoWireBytes {
			return false, nil
		}
		if len(metrics) >= protoMaxMetrics {
			return true, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		m, err := decodeMetric(b, points)
		if err != nil {
			return false, err
		}
		metrics = append(metrics, m)
		return true, nil
	})
	if err != nil {
		return nil, err
	}
	sm["metrics"] = metrics
	return sm, nil
}

func decodeMetric(data []byte, points *int) (map[string]any, error) {
	m := map[string]any{"dataPoints": 0}
	err := walkFields(data, 1, func(field int, wire uint64, r *protoReader) (bool, error) {
		if wire != protoWireBytes {
			return false, nil
		}
		switch field {
		case 1: // name
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			m["name"] = string(b)
			return true, nil
		case 2: // description
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			m["description"] = string(b)
			return true, nil
		case 5, 7, 9, 11: // gauge, sum, histogram, exponential_histogram
			b, err := r.bytes()
			if err != nil {
				return false, err
			}
			kind := map[int]string{5: "gauge", 7: "sum", 9: "histogram", 11: "exponentialHistogram"}[field]
			m["kind"] = kind
			count, total, ok, derr := decodeMetricData(b, kind, points)
			if derr != nil {
				return false, derr
			}
			m["dataPoints"] = count
			if ok {
				m["total"] = total
			}
			return true, nil
		}
		return false, nil
	})
	if err != nil {
		return nil, err
	}
	return m, nil
}

// decodeMetricData decodes a protobuf Gauge, Sum or Histogram data message.
// Gauge and Sum carry repeated NumberDataPoint data_points = 1; Histogram
// carries repeated HistogramDataPoint data_points = 1. It returns the data
// point count and, when at least one numeric value was present, their sum.
func decodeMetricData(data []byte, kind string, points *int) (int, float64, bool, error) {
	count := 0
	var total float64
	hasTotal := false
	err := walkFields(data, 2, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		if *points >= protoMaxMetrics*10 {
			return true, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		*points = *points + 1
		count++
		if kind != "gauge" && kind != "sum" {
			return true, nil
		}
		v, ok, err := decodeNumberDataPoint(b)
		if err != nil {
			return false, err
		}
		if ok {
			total += v
			hasTotal = true
		}
		return true, nil
	})
	if err != nil {
		return 0, 0, false, err
	}
	return count, total, hasTotal, nil
}

// decodeProtoNumberPoints walks a protobuf Gauge or Sum message: repeated
// NumberDataPoint data_points = 1. It returns the point count and summed
// numeric values.
func decodeProtoNumberPoints(data []byte) (int, float64, bool, error) {
	count := 0
	var total float64
	hasTotal := false
	err := walkFields(data, 3, func(field int, wire uint64, r *protoReader) (bool, error) {
		if field != 1 || wire != protoWireBytes {
			return false, nil
		}
		if count >= protoMaxMetrics*10 {
			return true, nil
		}
		b, err := r.bytes()
		if err != nil {
			return false, err
		}
		v, ok, err := decodeNumberDataPoint(b)
		if err != nil {
			return false, err
		}
		count++
		if ok {
			total += v
			hasTotal = true
		}
		return true, nil
	})
	if err != nil {
		return 0, 0, false, err
	}
	return count, total, hasTotal, nil
}

// decodeNumberDataPoint returns the point's as_double (field 4) or as_int
// (field 6) value.
func decodeNumberDataPoint(data []byte) (float64, bool, error) {
	var val float64
	found := false
	err := walkFields(data, 3, func(field int, wire uint64, r *protoReader) (bool, error) {
		switch field {
		case 4:
			if wire != protoWireI64 {
				return false, nil
			}
			v, err := r.fixed64()
			if err != nil {
				return false, err
			}
			f := math.Float64frombits(v)
			if !math.IsNaN(f) && !math.IsInf(f, 0) {
				val, found = f, true
			}
			return true, nil
		case 6:
			if wire != protoWireVarint {
				return false, nil
			}
			v, err := r.varint()
			if err != nil {
				return false, err
			}
			val, found = float64(int64(v)), true
			return true, nil
		}
		return false, nil
	})
	return val, found, err
}

// decodeOTLPMetricsJSON validates the OTLP JSON metrics envelope and returns
// it as a generic map for summarization.
func decodeOTLPMetricsJSON(data []byte) (map[string]any, error) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	return root, nil
}
