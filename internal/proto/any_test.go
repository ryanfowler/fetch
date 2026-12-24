package proto

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/anypb"
	_ "google.golang.org/protobuf/types/known/durationpb"
)

func TestAnyUsesTypesFromTheSchema(t *testing.T) {
	fds := createTestDescriptorSet()
	// No file imports wrapper.proto, so only the schema knows its types.
	fds.File = append(fds.File,
		protodesc.ToFileDescriptorProto(anypb.File_google_protobuf_any_proto),
		&descriptorpb.FileDescriptorProto{
			Name:       new("wrapper.proto"),
			Package:    new("wrapper"),
			Syntax:     new("proto3"),
			Dependency: []string{"google/protobuf/any.proto"},
			MessageType: []*descriptorpb.DescriptorProto{{
				Name: new("Wrapper"),
				Field: []*descriptorpb.FieldDescriptorProto{{
					Name:     new("payload"),
					Number:   new(int32(1)),
					Type:     new(descriptorpb.FieldDescriptorProto_TYPE_MESSAGE),
					TypeName: new(".google.protobuf.Any"),
				}},
			}},
		})
	schema, err := LoadFromDescriptorSet(fds)
	if err != nil {
		t.Fatal(err)
	}
	md, err := schema.FindMessage("wrapper.Wrapper")
	if err != nil {
		t.Fatal(err)
	}
	mt := schema.MessageType(md)

	tests := []struct {
		name  string
		input string
		field string
		want  string
	}{
		{"schema type", `{"payload":{"@type":"type.googleapis.com/testpkg.TestMessage","name":"x"}}`, "name", "x"},
		// The schema does not contain duration.proto, but the binary does.
		{"linked type", `{"payload":{"@type":"type.googleapis.com/google.protobuf.Duration","value":"3s"}}`, "value", "3s"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := JSONToProtobuf([]byte(tt.input), mt)
			if err != nil {
				t.Fatalf("JSONToProtobuf() error = %v", err)
			}
			output, err := ProtobufToJSON(data, mt)
			if err != nil {
				t.Fatalf("ProtobufToJSON() error = %v", err)
			}
			var got struct {
				Payload map[string]any `json:"payload"`
			}
			if err := json.Unmarshal(output, &got); err != nil {
				t.Fatal(err)
			}
			if got.Payload[tt.field] != tt.want {
				t.Fatalf("output = %s, want %s = %q", output, tt.field, tt.want)
			}
		})
	}

	if _, err := JSONToProtobuf([]byte(`{"payload":{"@type":"type.googleapis.com/unknown.Type"}}`), mt); err == nil {
		t.Fatal("JSONToProtobuf() accepted an unknown type")
	}
}

func TestAnyIgnoresSchemaDefinitionOfWellKnownType(t *testing.T) {
	// An incompatible definition made protojson panic.
	schema, err := LoadFromDescriptorSet(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{
		protodesc.ToFileDescriptorProto(anypb.File_google_protobuf_any_proto),
		{
			Name:    new("google/protobuf/duration.proto"),
			Package: new("google.protobuf"),
			Syntax:  new("proto3"),
			MessageType: []*descriptorpb.DescriptorProto{{
				Name: new("Duration"),
				Field: []*descriptorpb.FieldDescriptorProto{{
					Name:   new("other"),
					Number: new(int32(10)),
					Type:   new(descriptorpb.FieldDescriptorProto_TYPE_INT32),
				}},
			}},
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	md, err := schema.FindMessage("google.protobuf.Any")
	if err != nil {
		t.Fatal(err)
	}
	mt := schema.MessageType(md)
	data, err := JSONToProtobuf([]byte(`{"@type":"type.googleapis.com/google.protobuf.Duration","value":"3s"}`), mt)
	if err != nil {
		t.Fatal(err)
	}
	output, err := ProtobufToJSON(data, mt)
	if err != nil || !strings.Contains(string(output), `"3s"`) {
		t.Fatalf("ProtobufToJSON() = %s, %v, want 3s", output, err)
	}
}
