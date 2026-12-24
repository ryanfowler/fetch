package proto

import (
	"strings"
	"sync"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
)

// MessageType is a message type of a Schema. Conversions use the types of the
// schema for google.protobuf.Any values and extensions.
type MessageType struct {
	desc  protoreflect.MessageDescriptor
	types *typeResolver
}

// MessageType returns the type that md, a descriptor from s, describes.
func (s *Schema) MessageType(md protoreflect.MessageDescriptor) *MessageType {
	return &MessageType{desc: md, types: &typeResolver{schema: dynamicpb.NewTypes(s.files), remote: s.remote}}
}

// SetMessageLookup sets a function that finds a message type that s does not
// contain. Conversions use it for google.protobuf.Any values. lookup returns a
// schema that contains the type, or nil. It is called one time for each name.
// Call SetMessageLookup before MessageType.
func (s *Schema) SetMessageLookup(lookup func(name string) *Schema) {
	s.remote = &remoteTypes{lookup: lookup, types: make(map[protoreflect.FullName]protoreflect.MessageType)}
}

// remoteTypes holds the results of a message lookup function. A request and its
// response can use it at the same time.
type remoteTypes struct {
	lookup func(name string) *Schema

	mu    sync.Mutex
	types map[protoreflect.FullName]protoreflect.MessageType // nil if unknown
}

// maxLookupNameLen limits the type names that remoteTypes keeps and looks up,
// because a response can contain any name.
const maxLookupNameLen = 1024

func (r *remoteTypes) find(name protoreflect.FullName) protoreflect.MessageType {
	if r == nil || len(name) > maxLookupNameLen || !name.IsValid() {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if mt, ok := r.types[name]; ok {
		return mt
	}
	var mt protoreflect.MessageType
	if schema := r.lookup(string(name)); schema != nil {
		if md, err := schema.FindMessage(string(name)); err == nil {
			mt = dynamicpb.NewMessageType(md)
		}
	}
	r.types[name] = mt
	return mt
}

// typeResolver finds a type in the schema, or else in the types that are
// linked into the binary, or else with the lookup function of the schema. The
// linked google.protobuf types come first: protojson selects their special JSON
// forms by name, and panics when a schema defines such a type with other
// fields.
type typeResolver struct {
	schema *dynamicpb.Types
	remote *remoteTypes
}

func (r *typeResolver) FindMessageByName(name protoreflect.FullName) (protoreflect.MessageType, error) {
	linked, err := protoregistry.GlobalTypes.FindMessageByName(name)
	if err == nil && name.Parent() == "google.protobuf" {
		return linked, nil
	}
	if mt, schemaErr := r.schema.FindMessageByName(name); schemaErr == nil {
		return mt, nil
	}
	if err != nil {
		if mt := r.remote.find(name); mt != nil {
			return mt, nil
		}
	}
	return linked, err
}

func (r *typeResolver) FindMessageByURL(url string) (protoreflect.MessageType, error) {
	return r.FindMessageByName(protoreflect.FullName(url[strings.LastIndexByte(url, '/')+1:]))
}

func (r *typeResolver) FindExtensionByName(name protoreflect.FullName) (protoreflect.ExtensionType, error) {
	if xt, err := r.schema.FindExtensionByName(name); err == nil {
		return xt, nil
	}
	return protoregistry.GlobalTypes.FindExtensionByName(name)
}

func (r *typeResolver) FindExtensionByNumber(message protoreflect.FullName, field protoreflect.FieldNumber) (protoreflect.ExtensionType, error) {
	if xt, err := r.schema.FindExtensionByNumber(message, field); err == nil {
		return xt, nil
	}
	return protoregistry.GlobalTypes.FindExtensionByNumber(message, field)
}

// JSONToProtobuf converts JSON data to protobuf binary format.
func JSONToProtobuf(jsonData []byte, mt *MessageType) ([]byte, error) {
	msg := dynamicpb.NewMessage(mt.desc)

	// Configure unmarshaler to be lenient with field names.
	opts := protojson.UnmarshalOptions{
		DiscardUnknown: true,
		Resolver:       mt.types,
	}

	if err := opts.Unmarshal(jsonData, msg); err != nil {
		return nil, err
	}

	return proto.Marshal(msg)
}

// ProtobufToJSON converts protobuf binary data to JSON format.
func ProtobufToJSON(data []byte, mt *MessageType) ([]byte, error) {
	// Configure marshaler for readable output.
	return protobufToJSON(data, mt, protojson.MarshalOptions{
		Multiline:     true,
		Indent:        "  ",
		UseProtoNames: true,
	})
}

// ProtobufToJSONCompact converts protobuf binary data to compact JSON format.
func ProtobufToJSONCompact(data []byte, mt *MessageType) ([]byte, error) {
	return protobufToJSON(data, mt, protojson.MarshalOptions{UseProtoNames: true})
}

func protobufToJSON(data []byte, mt *MessageType, opts protojson.MarshalOptions) ([]byte, error) {
	msg := dynamicpb.NewMessage(mt.desc)
	if err := (proto.UnmarshalOptions{Resolver: mt.types}).Unmarshal(data, msg); err != nil {
		return nil, err
	}
	opts.Resolver = mt.types
	return opts.Marshal(msg)
}
