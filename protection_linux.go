package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// An isolated nftables table has its own name and timeout sets. The kernel
// expires each entry independently of process health. Never flush user rules.
type linuxGuard struct {
	table   string
	created bool
	run     func(string) error
}

func openTemporaryFirewall() (temporaryFirewall, error) {
	binary := systemCommand("nft")
	if binary == "" {
		return nil, errors.New("Temporary TCP blocks require nftables. Monitoring remains active")
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	g := &linuxGuard{table: fmt.Sprintf("netscope_%x", b)}
	run := func(input string, check bool) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		args := []string{"-f", "-"}
		if check {
			args = append([]string{"--check"}, args...)
		}
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = []string{"LANG=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
		cmd.Stdin = strings.NewReader(input)
		msg, err := cmd.CombinedOutput()
		if err != nil {
			if os.IsPermission(err) || strings.Contains(string(msg), "Operation not permitted") {
				return errors.New("Temporary TCP blocks require nftables permissions. Monitoring remains active")
			}
			return failure(string(msg), err)
		}
		return nil
	}
	g.run = func(s string) error { return run(s, false) }
	// A syntax and permission check does not create tables or filters.
	if err := run(g.initial(), true); err != nil {
		return nil, err
	}
	return g, nil
}
func (g *linuxGuard) Name() string { return "Linux nftables" }
func (g *linuxGuard) initial() string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s\n", g.table)
	for _, dir := range []string{"input", "output"} {
		field := "saddr"
		if dir == "output" {
			field = "daddr"
		}
		fmt.Fprintf(&b, "add chain inet %s %s { type filter hook %s priority -5; policy accept; }\n", g.table, dir, dir)
		for _, version := range []string{"4", "6"} {
			proto := "ip"
			if version == "6" {
				proto = "ip6"
			}
			fmt.Fprintf(&b, "add set inet %s %s%s { type ipv%s_addr . inet_service; flags timeout; timeout %ds; }\n", g.table, dir, version, version, int(blockDuration.Seconds()))
			fmt.Fprintf(&b, "add rule inet %s %s ct state new %s %s . tcp dport @%s%s drop\n", g.table, dir, proto, field, dir, version)
		}
	}
	return b.String()
}
func (g *linuxGuard) SetScope(t scope, add bool) error {
	set := "output"
	if t.Direction == "inbound" {
		set = "input"
	}
	if t.Peer.Is4() {
		set += "4"
	} else {
		set += "6"
	}
	op, prefix := "delete", ""
	if add {
		op = "add"
		if !g.created {
			prefix = g.initial()
		}
	} else if !g.created {
		return nil
	}
	// Both the port and the address originate from typed values.
	err := g.run(prefix + fmt.Sprintf("%s element inet %s %s { %s . %d }\n", op, g.table, set, t.Peer, t.Port))
	if !add && err != nil && strings.Contains(err.Error(), "No such file or directory") {
		return nil
	}
	if err == nil {
		g.created = true
	}
	return err
}
func (g *linuxGuard) Close() error {
	if !g.created {
		return nil
	}
	err := g.run(fmt.Sprintf("delete table inet %s\n", g.table))
	if err == nil {
		g.created = false
	}
	return err
}
