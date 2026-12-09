// Throwaway evaluation harness: dump every MFT record of a standalone $MFT
// file through Velocidex/go-ntfs into canonical JSON lines (one per record).
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"www.velocidex.com/golang/go-ntfs/parser"
)

const epochDelta = 116444736000000000

func raw(t time.Time) int64 { return t.UnixNano()/100 + epochDelta }

type TS struct {
	C, M, E, A     int64
	CS, MS, ES, AS string
}

func ts(c, m, e, a time.Time) TS {
	f := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.0000000Z") }
	return TS{raw(c), raw(m), raw(e), raw(a), f(c), f(m), f(e), f(a)}
}

type FN struct {
	Name      string `json:"name"`
	NS        string `json:"ns"`
	Parent    uint64 `json:"parent"`
	ParentSeq uint16 `json:"parent_seq"`
	Times     TS     `json:"times"`
	Real      uint64 `json:"real_size"`
	Alloc     uint64 `json:"alloc_size"`
}
type DA struct {
	Name     string `json:"name"`
	Resident bool   `json:"resident"`
	Size     int64  `json:"size"`
	VCNStart uint64 `json:"vcn_start"`
}
type Rec struct {
	Entry     int64   `json:"entry"`
	Error     string  `json:"error,omitempty"`
	Seq       uint16  `json:"seq"`
	InUse     bool    `json:"in_use"`
	IsDir     bool    `json:"is_dir"`
	BaseRef   uint64  `json:"base_ref"`
	BaseSeq   uint16  `json:"base_seq"`
	LinkCount uint16  `json:"link_count"`
	LSN       uint64  `json:"lsn"`
	SI        []TS    `json:"si"`
	SIFlags   []uint32 `json:"si_flags"`
	FN        []FN    `json:"fn"`
	Data      []DA    `json:"data"`
	Types     []int   `json:"attr_types"`
}

func dump(ntfs *parser.NTFSContext, id int64) (r Rec) {
	r.Entry = id
	defer func() {
		if p := recover(); p != nil {
			r = Rec{Entry: id, Error: fmt.Sprintf("panic: %v", p)}
		}
	}()
	e, err := ntfs.GetMFT(id)
	if err != nil {
		r.Error = err.Error()
		return
	}
	if !e.Magic().IsValid() {
		r.Error = "bad magic (not FILE)"
		return
	}
	r.Seq = e.Sequence_value()
	r.InUse = e.Flags().IsSet("ALLOCATED")
	r.IsDir = e.Flags().IsSet("DIRECTORY")
	br := e.Base_record_reference()
	r.BaseRef, r.BaseSeq = br&0xffffffffffff, uint16(br>>48)
	r.LinkCount = e.Link_count()
	r.LSN = e.Logfile_sequence_number()
	r.SI, r.FN, r.Data, r.Types, r.SIFlags = []TS{}, []FN{}, []DA{}, []int{}, []uint32{}
	for _, a := range e.EnumerateAttributes(ntfs) {
		t := int(a.Type().Value)
		r.Types = append(r.Types, t)
		switch t {
		case 0x10:
			si := ntfs.Profile.STANDARD_INFORMATION(a.Data(ntfs), 0)
			r.SI = append(r.SI, ts(si.Create_time().Time, si.File_altered_time().Time,
				si.Mft_altered_time().Time, si.File_accessed_time().Time))
			r.SIFlags = append(r.SIFlags, uint32(si.Flags().Value))
		case 0x30:
			fn := ntfs.Profile.FILE_NAME(a.Data(ntfs), 0)
			r.FN = append(r.FN, FN{fn.Name(), fn.NameType().Name, fn.MftReference(), fn.Seq_num(),
				ts(fn.Created().Time, fn.File_modified().Time, fn.Mft_modified().Time, fn.File_accessed().Time),
				fn.FilenameSize(), fn.Allocated_size()})
		case 0x80:
			d := DA{Name: a.Name(), Resident: a.IsResident(), Size: a.DataSize()}
			if !d.Resident {
				d.VCNStart = a.Runlist_vcn_start()
			}
			r.Data = append(r.Data, d)
		}
	}
	sort.Ints(r.Types)
	return
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: gomft <MFT>")
		os.Exit(2)
	}
	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	st, _ := f.Stat()
	const recSize = 1024
	ntfs := parser.GetNTFSContextFromRawMFT(f, 4096, recSize, parser.GetDefaultOptions())
	w := bufio.NewWriter(os.Stdout)
	enc := json.NewEncoder(w)
	n := st.Size() / recSize
	for id := int64(0); id < n; id++ {
		if err := enc.Encode(dump(ntfs, id)); err != nil {
			fmt.Fprintln(os.Stderr, "write:", err)
			os.Exit(1)
		}
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, "flush:", err)
		os.Exit(1)
	}
	if rem := st.Size() % recSize; rem != 0 {
		fmt.Fprintf(os.Stderr, "trailing %d bytes not a whole record\n", rem)
	}
}
