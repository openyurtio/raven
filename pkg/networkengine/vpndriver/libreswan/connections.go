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
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"
)

const (
	IKESAESTABLISHED   = "STATE_V2_ESTABLISHED_IKE_SA"
	ChILDSAESTABLISHED = "STATE_V2_ESTABLISHED_CHILD_SA"
)

// readConfiguredConnections reads the configured tunnel list without assuming
// that a failed status command means no tunnels exist.
func readConfiguredConnections(run func(...string) (*bytes.Buffer, error)) (map[string]bool, error) {
	out, err := run("auto", "--status")
	if err != nil {
		return nil, fmt.Errorf("read IPsec connection list: %w", err)
	}
	connections := make(map[string]bool)
	reg := regexp.MustCompile(`"([^"]+)"`)
	foundConnectionList := false
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "Connection list") {
			foundConnectionList = true
			continue
		}
		if foundConnectionList {
			for _, match := range reg.FindAllStringSubmatch(line, -1) {
				connections[match[1]] = false
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan IPsec connection list: %w", err)
	}
	if !foundConnectionList {
		return nil, fmt.Errorf("ipsec status output missing connection list")
	}
	return connections, nil
}

// readConnections uses one state snapshot for all configured tunnels. Never
// interpret a failed state query as evidence that tunnels are unestablished.
func readConnections(run func(...string) (*bytes.Buffer, error)) (map[string]bool, error) {
	connections, err := readConfiguredConnections(run)
	if err != nil || len(connections) == 0 {
		return connections, err
	}
	out, err := run("whack", "--showstates")
	if err != nil {
		return nil, fmt.Errorf("read IPsec connection states: %w", err)
	}
	ikeEstablished := make(map[string]bool)
	childEstablished := make(map[string]bool)
	scanner := bufio.NewScanner(out)
	for scanner.Scan() {
		line := scanner.Text()
		// Pluto quotes the connection name. Match it exactly so that a
		// state for "edge-10" cannot mark "edge-1" as established.
		_, quoted, ok := strings.Cut(line, `"`)
		if !ok {
			continue
		}
		name, state, ok := strings.Cut(quoted, `"`)
		if !ok {
			continue
		}
		if _, configured := connections[name]; !configured {
			continue
		}
		if strings.Contains(state, IKESAESTABLISHED) {
			ikeEstablished[name] = true
		}
		if strings.Contains(state, ChILDSAESTABLISHED) {
			childEstablished[name] = true
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan IPsec connection states: %w", err)
	}
	for name := range connections {
		connections[name] = ikeEstablished[name] && childEstablished[name]
	}
	return connections, nil
}
