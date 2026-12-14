package home

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

const noSession = "00000000000000000000000000000000"

func (c *controller) rpc(ctx context.Context, object, method string, values any, output any) error {
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "call", "params": []any{c.token, object, method, values}})
	b, err := c.request(ctx, "/ubus", "application/json", "", body)
	if err != nil {
		return err
	}
	var response struct {
		Result []json.RawMessage
		Error  json.RawMessage
	}
	if json.Unmarshal(b, &response) != nil {
		return errProtocol
	}
	if len(response.Result) < 1 || string(response.Result[0]) != "0" {
		return errAuth
	}
	if len(response.Result) != 2 || json.Unmarshal(response.Result[1], output) != nil {
		return errProtocol
	}
	return nil
}
func (c *controller) openWrtLogin(ctx context.Context, user, password string) error {
	c.token = noSession
	result := map[string]json.RawMessage{}
	err := c.rpc(ctx, "session", "login", map[string]any{"username": user, "password": password, "timeout": 900}, &result)
	if err != nil {
		return err
	}
	var token string
	if json.Unmarshal(result["ubus_rpc_session"], &token) != nil || len(token) != 32 || token == noSession || !allowedToken.MatchString(token) {
		return errAuth
	}
	c.token = token
	return nil
}
func (c *controller) openWrtClients(ctx context.Context) ([]Peer, error) {
	var result struct {
		Leases []struct {
			Host string `json:"hostname"`
			IP   string `json:"ipaddr"`
			MAC  string `json:"macaddr"`
		} `json:"dhcp_leases"`
	}
	if err := c.rpc(ctx, "luci-rpc", "getDHCPLeases", map[string]int{"family": 4}, &result); err != nil {
		return nil, err
	}
	if result.Leases == nil || len(result.Leases) > 4096 {
		return nil, errProtocol
	}
	var list []Peer
	for _, row := range result.Leases {
		if MAC(row.MAC) != "" && c.link.OnLink(row.IP) {
			list = append(list, Peer{IP: row.IP, MAC: MAC(row.MAC), Name: Friendly(row.Host), Source: OpenWrt, Online: "leased"})
		}
	}
	return list, nil
}

const uniBase = "/proxy/network/integration/v1/sites"

var siteID = regexp.MustCompile("^[A-Fa-f0-9]{8}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{4}-[A-Fa-f0-9]{12}$")

func (c *controller) findSite(ctx context.Context) error {
	b, err := c.request(ctx, uniBase+"?limit=2", "", "", nil)
	if err != nil {
		return err
	}
	var res struct {
		Data       []struct{ ID string }
		TotalCount int
	}
	if json.Unmarshal(b, &res) != nil {
		return errProtocol
	}
	if len(res.Data) > 1 || res.TotalCount > 1 {
		return errors.New("multiple UniFi sites found. Use a key limited to this home network or open the UniFi app")
	}
	if len(res.Data) != 1 || !siteID.MatchString(res.Data[0].ID) {
		return errProtocol
	}
	c.site = res.Data[0].ID
	return nil
}
func (c *controller) uniFiClients(ctx context.Context) ([]Peer, error) {
	var out []Peer
	for offset := 0; offset < 4096; {
		b, err := c.request(ctx, fmt.Sprintf("%s/%s/clients?limit=200&offset=%d", uniBase, c.site, offset), "", "", nil)
		if err != nil {
			return nil, err
		}
		var page struct {
			Offset, TotalCount int
			Data               []struct{ Name, Type, IPAddress, MACAddress string }
		}
		if json.Unmarshal(b, &page) != nil || page.Data == nil || page.Offset != offset || page.TotalCount > 4096 || len(page.Data) > 200 {
			return nil, errProtocol
		}
		for _, row := range page.Data {
			if row.Type != "WIRED" && row.Type != "WIRELESS" || MAC(row.MACAddress) == "" || !c.link.OnLink(row.IPAddress) {
				continue
			}
			connection := "Ethernet"
			if strings.EqualFold(row.Type, "WIRELESS") {
				connection = "Wi-Fi"
			}
			out = append(out, Peer{IP: row.IPAddress, MAC: MAC(row.MACAddress), Name: Friendly(row.Name), Source: UniFi, Connection: connection, Online: "online"})
		}
		offset += len(page.Data)
		if offset >= page.TotalCount {
			return out, nil
		}
		if len(page.Data) == 0 {
			return nil, errProtocol
		}
	}
	return nil, errProtocol
}
