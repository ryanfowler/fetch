package proto

import (
	"strings"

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
	return &MessageType{desc: md, types: &typeResolver{schema: dynamicpb.NewTypes(s.files)}}
}

// typeResolver finds a type in the schema, or else in the types that are
// linked into the binary. The linked google.protobuf types come first: protojson
// selects their special JSON forms by name, and panics when a schema defines
// such a type with other fields.
type typeResolver struct {
	schema *dynamicpb.Types
}

func (r *typeResolver) FindMessageByName(name protoreflect.FullName) (protoreflect.MessageType, error) {
	linked, err := protoregistry.GlobalTypes.FindMessageByName(name)
	if err == nil && name.Parent() == "google.protobuf" {
		return linked, nil
	}
	if mt, schemaErr := r.schema.FindMessageByName(name); schemaErr == nil {
		return mt, nil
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
