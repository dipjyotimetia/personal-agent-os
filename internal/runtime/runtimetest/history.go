package runtimetest

import (
	"bytes"

	historypb "go.temporal.io/api/history/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// HistoryContent returns every string and bytes value of every field in
// the history, decoded (payload data is raw bytes, not base64), separated by
// newlines. Scanning this, rather than the protojson text, finds content in
// payloads, failure messages, headers and memo alike.
func HistoryContent(h *historypb.History) []byte {
	var buf bytes.Buffer
	if h != nil {
		walk(h.ProtoReflect(), &buf)
	}
	return buf.Bytes()
}

func walk(m protoreflect.Message, buf *bytes.Buffer) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				scalar(fd, l.Get(i), buf)
			}
		case fd.IsMap():
			v.Map().Range(func(k protoreflect.MapKey, mv protoreflect.Value) bool {
				buf.WriteString(k.String())
				buf.WriteByte('\n')
				scalar(fd.MapValue(), mv, buf)
				return true
			})
		default:
			scalar(fd, v, buf)
		}
		return true
	})
}

func scalar(fd protoreflect.FieldDescriptor, v protoreflect.Value, buf *bytes.Buffer) {
	switch fd.Kind() {
	case protoreflect.MessageKind, protoreflect.GroupKind:
		walk(v.Message(), buf)
	case protoreflect.StringKind:
		buf.WriteString(v.String())
		buf.WriteByte('\n')
	case protoreflect.BytesKind:
		buf.Write(v.Bytes())
		buf.WriteByte('\n')
	}
}

// CloneHistory deep-copies a history (for negative controls that mutate it).
func CloneHistory(h *historypb.History) *historypb.History {
	return proto.Clone(h).(*historypb.History)
}
