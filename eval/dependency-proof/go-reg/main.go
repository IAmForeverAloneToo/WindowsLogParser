// Throwaway evaluation harness: dump a hive (optionally after applying
// transaction logs with regparser.RecoverHive) as canonical JSON lines.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"www.velocidex.com/golang/regparser"
)

type Val struct {
	Name  string `json:"name"`
	Type  uint32 `json:"type"`
	Size  int    `json:"size"`
	Data  string `json:"data"`
	Error string `json:"error,omitempty"`
}
type Key struct {
	Path   string `json:"path"`
	LW     uint64 `json:"lw"`
	LWLib  string `json:"lw_lib"`
	Values []Val  `json:"values"`
	Error  string `json:"subkeys_error,omitempty"`
}

func repr(b []byte) string {
	if len(b) <= 64 {
		return hex.EncodeToString(b)
	}
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

var keys []Key
var guardHits int

func walk(r *regparser.Registry, nk *regparser.CM_KEY_NODE, path string, seen map[int64]bool, depth int) {
	k := Key{Path: path, Values: []Val{}}
	k.LW = regparser.ParseUint64(r.Reader, nk.Offset+r.Profile.Off_CM_KEY_NODE_LastWriteTime)
	k.LWLib = nk.LastWriteTime().UTC().Format("2006-01-02T15:04:05.0000000Z")
	for _, v := range nk.Values() {
		vd := v.ValueData()
		val := Val{Name: v.ValueName(), Type: v.Type(), Size: len(vd.Data), Data: repr(vd.Data)}
		if vd.Error != nil {
			val.Error = vd.Error.Error()
		}
		k.Values = append(k.Values, val)
	}
	sort.Slice(k.Values, func(i, j int) bool { return k.Values[i].Name < k.Values[j].Name })
	keys = append(keys, k)
	if depth > 512 {
		guardHits++
		return
	}
	for _, sk := range nk.Subkeys() {
		if seen[sk.Offset] {
			guardHits++
			continue
		}
		seen[sk.Offset] = true
		p := sk.Name()
		if path != "" {
			p = path + "\\" + p
		}
		walk(r, sk, p, seen, depth+1)
	}
}

func main() {
	meta := map[string]any{"lib": "regparser"}
	defer func() {
		if p := recover(); p != nil {
			meta["panic"] = fmt.Sprint(p)
			b, _ := json.Marshal(map[string]any{"meta": meta})
			fmt.Println(string(b))
			os.Exit(3)
		}
	}()
	hive, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	src := hive
	if len(os.Args) > 2 {
		var logs []*os.File
		for _, p := range os.Args[2:] {
			l, err := os.Open(p)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			logs = append(logs, l)
		}
		rec, err := regparser.RecoverHive(hive, logs...)
		if err != nil {
			meta["recovery_error"] = err.Error()
		} else {
			meta["recovered"] = true
			defer os.Remove(rec.Name())
			src = rec
		}
	}
	r, err := regparser.NewRegistry(src)
	if err != nil {
		meta["fatal"] = err.Error()
	} else {
		root := r.Profile.HCELL(r.Reader, 0x1000+int64(r.BaseBlock.RootCell())).KeyNode()
		if root == nil {
			meta["fatal"] = "no root key node"
		} else {
			meta["root_name"] = root.Name()
			walk(r, root, "", map[int64]bool{root.Offset: true}, 0)
		}
	}
	nv := 0
	for _, k := range keys {
		nv += len(k.Values)
	}
	meta["keys"], meta["values"], meta["guard_hits"] = len(keys), nv, guardHits
	sort.Slice(keys, func(i, j int) bool { return strings.ToLower(keys[i].Path) < strings.ToLower(keys[j].Path) })
	w := bufio.NewWriter(os.Stdout)
	b, _ := json.Marshal(map[string]any{"meta": meta})
	w.Write(append(b, '\n'))
	for _, k := range keys {
		b, _ := json.Marshal(k)
		w.Write(append(b, '\n'))
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "flush:", err)
		os.Exit(1)
	}
}
