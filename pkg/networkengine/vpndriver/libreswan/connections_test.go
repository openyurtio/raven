/*
 * Copyright 2022 The OpenYurt Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package libreswan

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestReadConnectionsUsesOneStateSnapshot(t *testing.T) {
	var status, states strings.Builder
	status.WriteString("Connection list:\n")
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("tunnel-%02d", i)
		fmt.Fprintf(&status, "000 %q: configured\n", name)
		fmt.Fprintf(&states, "000 #1: %q %s\n", name, IKESAESTABLISHED)
		if i%2 == 0 {
			fmt.Fprintf(&states, "000 #2: %q %s\n", name, ChILDSAESTABLISHED)
		}
	}
	calls := 0
	connections, err := readConnections(func(args ...string) (*bytes.Buffer, error) {
		calls++
		switch strings.Join(args, " ") {
		case "auto --status":
			return bytes.NewBufferString(status.String()), nil
		case "whack --showstates":
			return bytes.NewBufferString(states.String()), nil
		default:
			return nil, fmt.Errorf("unexpected command: %v", args)
		}
	})
	if err != nil || len(connections) != 40 || calls != 2 {
		t.Fatalf("connections=%d calls=%d err=%v", len(connections), calls, err)
	}
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("tunnel-%02d", i)
		if connections[name] != (i%2 == 0) {
			t.Errorf("incorrect establishment state for %s", name)
		}
	}
}

func TestReadConnectionsCommandFailure(t *testing.T) {
	failure := errors.New("exit status 33")
	for _, failedCommand := range []string{"auto --status", "whack --showstates"} {
		t.Run(failedCommand, func(t *testing.T) {
			connections, err := readConnections(func(args ...string) (*bytes.Buffer, error) {
				if strings.Join(args, " ") == failedCommand {
					return nil, failure
				}
				return bytes.NewBufferString("Connection list:\n000 \"peer\": configured\n"), nil
			})
			if !errors.Is(err, failure) || connections != nil {
				t.Fatalf("expected failed snapshot, got %v, %v", connections, err)
			}
		})
	}
}

func TestReadConnectionsEmptyList(t *testing.T) {
	calls := 0
	connections, err := readConnections(func(args ...string) (*bytes.Buffer, error) {
		calls++
		return bytes.NewBufferString("Connection list:\n"), nil
	})
	if err != nil || connections == nil || len(connections) != 0 || calls != 1 {
		t.Fatalf("expected a valid empty list, got %v calls=%d err=%v", connections, calls, err)
	}
}

func TestReadConnectionsTruncatedOutput(t *testing.T) {
	for _, output := range []string{"unexpected output", "Connection list:\n" + strings.Repeat("x", 128*1024)} {
		connections, err := readConnections(func(...string) (*bytes.Buffer, error) {
			return bytes.NewBufferString(output), nil
		})
		if err == nil || connections != nil {
			t.Fatalf("expected incomplete snapshot to fail, got %v, %v", connections, err)
		}
	}
}

func TestReadConnectionsIncompleteStateSnapshot(t *testing.T) {
	connections, err := readConnections(func(args ...string) (*bytes.Buffer, error) {
		if strings.Join(args, " ") == "auto --status" {
			return bytes.NewBufferString("Connection list:\n000 \"peer\": configured\n"), nil
		}
		return bytes.NewBufferString("000 #1: \"peer\" " + IKESAESTABLISHED + "\n" + strings.Repeat("x", 128*1024)), nil
	})
	if err == nil || connections != nil {
		t.Fatalf("expected incomplete state snapshot to fail, got %v, %v", connections, err)
	}
}

func TestReadConnectionsOverlappingNames(t *testing.T) {
	connections, err := readConnections(func(args ...string) (*bytes.Buffer, error) {
		switch strings.Join(args, " ") {
		case "auto --status":
			return bytes.NewBufferString("Connection list:\n000 \"edge-1\": configured\n000 \"edge-10\": configured\n"), nil
		case "whack --showstates":
			return bytes.NewBufferString(fmt.Sprintf(`000 State list:
000 #1: "edge-10" %s
000 #2: "edge-10" %s
000 #3: "unknown" %s
000 #4: "edge-1
`, IKESAESTABLISHED, ChILDSAESTABLISHED, IKESAESTABLISHED)), nil
		default:
			return nil, fmt.Errorf("unexpected command: %v", args)
		}
	})
	if err != nil || len(connections) != 2 || connections["edge-1"] || !connections["edge-10"] {
		t.Fatalf("expected only edge-10 to be established, got %v, err=%v", connections, err)
	}
}
