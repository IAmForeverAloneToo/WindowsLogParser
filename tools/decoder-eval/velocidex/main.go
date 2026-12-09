// Velocidex/evtx evaluation dumper (test tooling only).
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/evtx"
)

func main() {
	fd, err := os.Open(os.Args[1])
	if err != nil {
		panic(err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	chunks, err := evtx.GetChunks(fd)
	if err != nil {
		enc.Encode(map[string]any{"error": "GetChunks: " + err.Error()})
		return
	}
	for ci, c := range chunks {
		func() {
			defer func() {
				if r := recover(); r != nil {
					enc.Encode(map[string]any{"error": fmt.Sprintf("panic: %v", r), "chunk_offset": c.Offset})
				}
			}()
			recs, err := c.Parse(0)
			if err != nil {
				enc.Encode(map[string]any{"error": "chunk parse: " + err.Error(), "chunk_offset": c.Offset})
			}
			for _, r := range recs {
				out := map[string]any{"chunk_index": ci, "chunk_offset": c.Offset,
					"record_id": r.Header.RecordID, "header_filetime": r.Header.FileTime}
				m, ok := r.Event.(*ordereddict.Dict)
				if ok {
					if ev, ok := ordereddict.GetMap(m, "Event"); ok {
						out["event"] = ev
					} else {
						out["event_raw"] = m
					}
				} else {
					out["event_raw"] = r.Event
				}
				enc.Encode(out)
			}
		}()
	}
}
