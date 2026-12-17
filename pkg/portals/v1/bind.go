// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package portalsv1

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// Format implements fmt.Formatter so secret token bytes are redacted when
// formatted with fmt verbs (e.g. %v, %+v, %s).
//
// Note: protobuf-go does not honour debug_redact in String() or prototext, so
// Secret must never be logged or passed to a logger as a value; Format only
// covers fmt verbs.
func (x *Secret) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		b.WriteString("value:[REDACTED]")
		if meta := x.GetMetadata(); meta != nil {
			fmt.Fprintf(&b, " metadata:<%v>", meta)
		}
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}

func formatSecrets(b *strings.Builder, secrets map[string]*Secret) {
	if len(secrets) == 0 {
		return
	}
	b.WriteString(" secrets:{")
	for i, k := range slices.Sorted(maps.Keys(secrets)) {
		if i > 0 {
			b.WriteString(" ")
		}
		if v := secrets[k]; v == nil {
			fmt.Fprintf(b, "%s:<nil>", k)
		} else {
			fmt.Fprintf(b, "%s:<%v>", k, v)
		}
	}
	b.WriteString("}")
}

// Format implements fmt.Formatter so secret token bytes are redacted when
// formatted with fmt verbs (e.g. %v, %+v, %s).
//
// Note: protobuf-go does not honour debug_redact in String() or prototext, so
// PodSecrets must never be logged or passed to a logger as a value; Format only
// covers fmt verbs.
func (x *PodSecrets) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		fmt.Fprintf(&b, "pod_uid:%q", x.GetPodUid())
		formatSecrets(&b, x.GetSecrets())
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}

// Format implements fmt.Formatter so secret token bytes are redacted when
// formatted with fmt verbs (e.g. %v, %+v, %s).
func (x *ControllerPush) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		fmt.Fprintf(&b, "push_id:%q", x.GetPushId())
		switch act := x.GetAction().(type) {
		case *ControllerPush_Policy:
			fmt.Fprintf(&b, " policy:<%v>", act.Policy)
		case *ControllerPush_Secrets:
			fmt.Fprintf(&b, " secrets:<%v>", act.Secrets)
		case *ControllerPush_Unbind:
			fmt.Fprintf(&b, " unbind:<%v>", act.Unbind)
		}
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}

// Format implements fmt.Formatter so secret token bytes are redacted when
// formatted with fmt verbs (e.g. %v, %+v, %s).
func (x *ControllerMessage) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		switch payload := x.GetPayload().(type) {
		case *ControllerMessage_Push:
			fmt.Fprintf(&b, "push:<%v>", payload.Push)
		case *ControllerMessage_Get:
			fmt.Fprintf(&b, "get:<%v>", payload.Get)
		case *ControllerMessage_NamespaceDefault:
			fmt.Fprintf(&b, "namespace_default:<%v>", payload.NamespaceDefault)
		}
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}

// Format implements fmt.Formatter so secret token bytes are redacted when
// formatted with fmt verbs (e.g. %v, %+v, %s).
//
// Note: protobuf-go does not honour debug_redact in String() or prototext, so
// StoredBinding must never be logged or passed to a logger as a value; Format only
// covers fmt verbs.
func (x *StoredBinding) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		fmt.Fprintf(&b, "pod_uid:%q identity:%q policy:<%v> bound:%v revision:%q", x.GetPodUid(), x.GetIdentity(), x.GetPolicy(), x.GetBound(), x.GetRevision())
		formatSecrets(&b, x.GetSecrets())
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}

// Format implements fmt.Formatter so secret token bytes are redacted for fmt verbs.
// protobuf-go does not honour debug_redact in String() or prototext.
func (x *BindRequest) Format(f fmt.State, c rune) {
	var b strings.Builder
	if x == nil {
		b.WriteString("<nil>")
	} else {
		fmt.Fprintf(&b, "pod_uid:%q policy:<%v> wait:%v revision:%q", x.GetPodUid(), x.GetPolicy(), x.GetWait(), x.GetRevision())
		formatSecrets(&b, x.GetSecrets())
	}
	if _, err := io.WriteString(f, b.String()); err != nil {
		return
	}
}
