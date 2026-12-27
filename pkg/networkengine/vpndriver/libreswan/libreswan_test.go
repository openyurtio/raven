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
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	iptablesutil "github.com/openyurtio/raven/pkg/networkengine/util/iptables"
	netlinkutil "github.com/openyurtio/raven/pkg/networkengine/util/netlink"
	"github.com/openyurtio/raven/pkg/types"
)

type whackMock struct {
	connections map[string]string
	cmdHistory  []string
}

func (w *whackMock) whackCmd(args ...string) error {
	str := strings.Join(args, " ")
	w.cmdHistory = append(w.cmdHistory, str)
	if w.connections == nil {
		w.connections = make(map[string]string)
	}
	var connName string
	var op string // "add" or "del"
	for k, v := range args {
		if v == "--name" && len(args) > k+1 {
			connName = args[k+1]
		}
		if v == "--to" {
			op = "add"
		}
		if v == "--delete" {
			op = "del"
		}
	}
	if connName == "" {
		return errors.New("connection name is empty")
	}
	switch op {
	case "add":
		w.connections[connName] = str
	case "del":
		delete(w.connections, connName)
	}
	return nil
}

func TestLibreswan_Apply(t *testing.T) {
	originalIPsecCmd := ipsecCmd
	t.Cleanup(func() { ipsecCmd = originalIPsecCmd })
	ipsecCmd = func(...string) (*bytes.Buffer, error) {
		return bytes.NewBufferString("Connection list:"), nil
	}

	localGwIP := "192.168.0.1"
	remoteGw1IP := "192.168.0.2"
	remoteGw2IP := "192.168.0.3"
	localSubnet := []string{"10.244.0.0/24", "10.244.1.0/24"}
	remoteGw1Subnets := []string{"10.244.2.0/24", "10.244.3.0/24"}
	remoteGw2Subnets := []string{"10.244.4.0/24", "10.244.5.0/24"}

	testcases := []struct {
		name             string
		nodeName         string
		network          *types.Network
		expectedConnName map[string]struct{}
		shouldCleanup    bool
		findCentralGw    func(network *types.Network) *types.Endpoint
	}{
		{
			name:     "no-NATed-gateway",
			nodeName: "localGwNode",
			expectedConnName: map[string]struct{}{
				// localGw to remoteGw1
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[1]): {},
				// localGw to remoteGw2
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[0]): {},
			},
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "localGw",
					NodeName:    "localGwNode",
					Subnets:     localSubnet,
					PrivateIP:   localGwIP,
					PublicIP:    "1.1.1.1",
					UnderNAT:    false,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"remoteGw1": {
						GatewayName: "remoteGw1",
						NodeName:    "remoteNode1",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    false,
					},
					"remoteGw2": {
						GatewayName: "remoteGw2",
						NodeName:    "remoteNode2",
						Subnets:     remoteGw2Subnets[:1],
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    false,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return network.LocalEndpoint
			},
		}, {
			name:     "all-NATed-gateway",
			nodeName: "localGwNode",
			// It is unable to set up any vpn connections in such case and should clean up vpn connections
			expectedConnName: map[string]struct{}{},
			shouldCleanup:    false,
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "localGw",
					NodeName:    "localGwNode",
					Subnets:     []string{"10.244.0.0/24", "10.244.1.0/24"},
					PrivateIP:   "192.168.0.1",
					PublicIP:    "1.1.1.1",
					UnderNAT:    true,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"remoteGw1": {
						GatewayName: "remoteGw1",
						NodeName:    "remoteNode1",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    true,
					},
					"remoteGw2": {
						GatewayName: "remoteGw2",
						NodeName:    "remoteNode2",
						Subnets:     remoteGw2Subnets,
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    true,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return nil
			},
		}, {
			name:     "NATed-gateway-connect-to-central-gateway",
			nodeName: "localGwNode",
			expectedConnName: map[string]struct{}{
				// Direct connection to the central gateway
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[1]): {},
				// Connection that forwards traffic of other NATed gateway
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw2Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw2Subnets[1]): {},
			},
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "localGw",
					NodeName:    "localGwNode",
					Subnets:     localSubnet,
					PrivateIP:   localGwIP,
					PublicIP:    "1.1.1.1",
					UnderNAT:    true,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"centralGw": {
						GatewayName: "centralGw",
						NodeName:    "centralGwNode",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    false,
					},
					"remoteGw": {
						GatewayName: "remoteGw",
						NodeName:    "remoteNode",
						Subnets:     remoteGw2Subnets,
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    true,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return network.RemoteEndpoints["centralGw"]
			},
		},
		{
			name:     "NATed-gateway-connect-to-central-gateway-and-not-NATed-gateway",
			nodeName: "localGwNode",
			expectedConnName: map[string]struct{}{
				// Direct connection to remoteGw1 (central gateway)
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[1]): {},
				// Direct connection to remoteGw2
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[1]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[1]): {},
				// No need to add subnets of the not NATed gateway into left subnets
			},
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "localGw",
					NodeName:    "localGwNode",
					Subnets:     localSubnet,
					PrivateIP:   localGwIP,
					PublicIP:    "1.1.1.1",
					UnderNAT:    true,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"remoteGw1": {
						GatewayName: "remoteGw1",
						NodeName:    "remoteGwNode1",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    false,
					},
					"remoteGw2": {
						GatewayName: "remoteGw2",
						NodeName:    "remoteGwNode2",
						Subnets:     remoteGw2Subnets,
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    false,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return network.RemoteEndpoints["remoteGw1"]
			},
		},
		{
			name:     "central-gateway-connect-to-NATed-gateways",
			nodeName: "centralGwNode",
			expectedConnName: map[string]struct{}{
				// Direct connection to remoteGw1
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[1]): {},
				// Direct connection to remoteGw2
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[1]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[1]): {},
				// Connections that forward traffic between remoteGw1 and remoteGw2
				connectionName(localGwIP, remoteGw1IP, remoteGw2Subnets[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, remoteGw2Subnets[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, remoteGw2Subnets[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, remoteGw2Subnets[1], remoteGw1Subnets[1]): {},

				connectionName(localGwIP, remoteGw2IP, remoteGw1Subnets[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, remoteGw1Subnets[0], remoteGw2Subnets[1]): {},
				connectionName(localGwIP, remoteGw2IP, remoteGw1Subnets[1], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, remoteGw1Subnets[1], remoteGw2Subnets[1]): {},
			},
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "centralGw",
					NodeName:    "centralGwNode",
					Subnets:     localSubnet,
					PrivateIP:   localGwIP,
					PublicIP:    "1.1.1.1",
					UnderNAT:    false,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"remoteGw1": {
						GatewayName: "remoteGw1",
						NodeName:    "remoteGwNode1",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    true,
					},
					"remoteGw2": {
						GatewayName: "remoteGw2",
						NodeName:    "remoteGwNode12",
						Subnets:     remoteGw2Subnets,
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    true,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return network.LocalEndpoint
			},
		}, {
			name:     "central-gateway-connect-to-NATed-gateways-and-not-NATed-gateway",
			nodeName: "centralGwNode",
			expectedConnName: map[string]struct{}{
				// Direct connection to remoteGw1
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[0], remoteGw1Subnets[1]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[0]): {},
				connectionName(localGwIP, remoteGw1IP, localSubnet[1], remoteGw1Subnets[1]): {},
				// Direct connection to remoteGw2
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[0]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[0], remoteGw2Subnets[1]): {},
				connectionName(localGwIP, remoteGw2IP, localSubnet[1], remoteGw2Subnets[1]): {},
			},
			network: &types.Network{
				LocalEndpoint: &types.Endpoint{
					GatewayName: "centralGw",
					NodeName:    "centralGwNode",
					Subnets:     localSubnet,
					PrivateIP:   localGwIP,
					PublicIP:    "1.1.1.1",
					UnderNAT:    false,
				},
				RemoteEndpoints: map[types.GatewayName]*types.Endpoint{
					"remoteGw1": {
						GatewayName: "remoteGw1",
						NodeName:    "remoteGwNode1",
						Subnets:     remoteGw1Subnets,
						PrivateIP:   remoteGw1IP,
						PublicIP:    "1.1.1.2",
						UnderNAT:    true,
					},
					"remoteGw2": {
						GatewayName: "remoteGw2",
						NodeName:    "remoteGwNode12",
						Subnets:     remoteGw2Subnets,
						PrivateIP:   remoteGw2IP,
						PublicIP:    "1.1.1.3",
						UnderNAT:    false,
					},
				},
			},
			findCentralGw: func(network *types.Network) *types.Endpoint {
				return network.LocalEndpoint
			},
		},
	}
	for _, v := range testcases {
		t.Run(v.name, func(t *testing.T) {
			var cleanup bool
			netlinkutil.XfrmPolicyFlush = func() error {
				cleanup = true
				return nil
			}
			w := &whackMock{}
			whackCmd = w.whackCmd
			a := assert.New(t)
			l := &libreswan{
				connections: make(map[string]bool),
				nodeName:    types.NodeName(v.nodeName),
			}
			var err error
			l.iptables, err = iptablesutil.New()
			a.NoError(err)
			a.NoError(l.Apply(v.network, nil)) // libreswan will not use route driver mtu fn
			connName := make(map[string]struct{})
			for name := range w.connections {
				connName[name] = struct{}{}
			}
			a.Equal(v.expectedConnName, connName)
			a.Equal(v.shouldCleanup, cleanup)
		})
	}
}

func TestLibreswanApplyStatusFailure(t *testing.T) {
	network := &types.Network{
		LocalEndpoint:   &types.Endpoint{NodeName: "cloud"},
		RemoteEndpoints: make(map[types.GatewayName]*types.Endpoint),
	}
	existing := make(map[string]bool)
	var status strings.Builder
	status.WriteString("Connection list:\n")
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("edge-%d", i)
		gateway := types.GatewayName(name)
		network.RemoteEndpoints[gateway] = &types.Endpoint{
			GatewayName: gateway,
			NodeName:    types.NodeName(name),
			UnderNAT:    true,
		}
		existing[name] = true
		fmt.Fprintf(&status, "000 %q: configured\n", name)
	}

	originalIPsecCmd, originalWhackCmd := ipsecCmd, whackCmd
	t.Cleanup(func() { ipsecCmd, whackCmd = originalIPsecCmd, originalWhackCmd })
	failure := errors.New("status unavailable")
	for _, failedCommand := range []string{"auto --status", "whack --showstates"} {
		t.Run(failedCommand, func(t *testing.T) {
			whackCmd = func(...string) error {
				t.Fatal("must not change tunnels when status is unavailable")
				return nil
			}
			ipsecCmd = func(args ...string) (*bytes.Buffer, error) {
				if strings.Join(args, " ") == failedCommand {
					return nil, failure
				}
				return bytes.NewBufferString(status.String()), nil
			}
			l := &libreswan{nodeName: "cloud", connections: maps.Clone(existing)}
			if err := l.Apply(network, nil); !errors.Is(err, failure) {
				t.Fatalf("expected status failure, got %v", err)
			}
			if !maps.Equal(l.connections, existing) {
				t.Fatalf("existing tunnel state was lost: %v", l.connections)
			}
		})
	}
}

func TestIPsecCmdRetries(t *testing.T) {
	dir := t.TempDir()
	// Use a local executable so the test exercises stdout, stderr and the
	// process exit status without contacting a running Pluto daemon.
	const script = `#!/bin/sh
if [ ! -f "$0.started" ]; then
    : > "$0.started"
    echo "stale output"
    echo "stale error" >&2
    exit 33
fi
echo "$*"
if [ "$1" = "whack" ]; then
    echo "Pluto is not running" >&2
    exit 33
fi
`
	if err := os.WriteFile(filepath.Join(dir, "ipsec"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)

	out, err := ipsecCmdFn("auto", "--status")
	if err != nil || out == nil || out.String() != "auto --status\n" {
		t.Fatalf("expected only the successful attempt's output, got %v, %v", out, err)
	}

	out, err = ipsecCmdFn("whack", "--showstates")
	var exitErr *exec.ExitError
	if out != nil || !errors.As(err, &exitErr) || exitErr.ExitCode() != 33 {
		t.Fatalf("expected exit status 33 and no snapshot, got %v, %v", out, err)
	}
	if !strings.HasSuffix(err.Error(), "stdout: whack --showstates\n, stderr: Pluto is not running\n") {
		t.Errorf("expected only the final attempt's diagnostics, got %v", err)
	}
}
