# Choosing the disk image readers (evaluation only)

Not product code: a throwaway harness that reads the same images with every candidate Rust
library and prints sizes and SHA-256s in one line format, and `reference.py`, which prints the same
from libyal's Python bindings and The Sleuth Kit. WLP links only the libraries chosen here
(see [docs/disk-images.md](../../docs/disk-images.md)).

```
cargo run --release -- media <sootmark-ewf|ewf|sootmark-vhdx|vhdx-core|vhd-core|vmdk-core|vmdk-core-chain|raw> <image>
cargo run --release -- files <sootmark-disk|ntfs> <raw image> [<partition offset>]
cargo run --release -- vss <sootmark-vss|vsc-core> <raw image> [<partition offset>]
python3 -I reference.py media <ewf|vhdi|vmdk|qcow|raw> <image>     # libewf, libvhdi, libvmdk, libqcow
python3 -I reference.py files <raw image> [<offset>]               # TSK fls -r -p and icat
python3 -I reference.py vss <raw image> [<offset>]                 # libvshadow
bash make-volume.sh <out>   # an NTFS volume with the hard cases, in a GPT disk (ntfs-3g, FUSE)
```

References: libewf-python 20260924, libvhdi-python 20260901, libvmdk-python 20260714,
libvshadow-python 20260714, libqcow-python 20260703 (PyPI), The Sleuth Kit 4.12.1, qemu-img
(Ubuntu 24.04), ewfacquire/ewfexport 20140814. Images: dfVFS's test data at commit
`4699b0cb7b5804e4176530b88b66af2e12b5f07f` (`tests/fixtures/image-samples.lock`) and volumes made
with `make-volume.sh`, converted to every container format with `qemu-img convert` and
`ewfacquire`.

## Results

| Check | Candidates | Result |
|---|---|---|
| E01 media: `ext2.E01`, `ext2.split.E01` (two segments), the generated disk as E01 with deflate and without compression | sootmark-ewf 0.1.3, ewf 0.4.10 | both equal libewf |
| E01 with one byte flipped inside a compressed chunk | sootmark-ewf, ewf | sootmark-ewf refuses the chunk ("chunk Adler-32 mismatch"); **ewf returns different bytes without an error** (libewf returns a third result) |
| VHD media: `ntfs-fixed.vhd`, `ntfs-dynamic.vhd`, `ext2.vhd`, the generated disk as fixed and dynamic VHD | vhd-core 0.1.4 | equal to libvhdi |
| `image.vhd` (footer checksum stored `0xfffff683`, computed `0xffffef25`) | vhd-core | refused, as qemu-img refuses it; libvhdi reads 104,448 bytes |
| Differencing VHD and VHDX | vhd-core, sootmark-vhdx, vhdx-core | all refuse explicitly; libvhdi fails without the parent |
| VHDX media: `ntfs-fixed.vhdx`, `ntfs-dynamic.vhdx`, `ext2.vhdx`, the generated disk as dynamic and fixed VHDX | sootmark-vhdx 0.1.4, vhdx-core 0.4.1 | both equal libvhdi |
| VMDK media: `ext2.vmdk`, the generated disk as monolithic sparse, stream-optimized, split sparse and monolithic flat | vmdk-core 0.8.4 | equal to libvmdk and to the raw disk |
| VMDK delta `ext2-differential.vmdk` on `ext2.vmdk` | vmdk-core `VmdkFileReader`, `VmdkChainReader` | **the file reader alone silently returns the delta without its parent**; the chain reader equals libvmdk with the parent set and `qemu-img convert`. WLP uses the chain reader, and checks each parent's CID itself |
| NTFS files: the generated volume (compressed, sparse, fragmented, resident, ADS, hard link, Unicode, 300-file folder), dfVFS `ntfs.raw` and `vss.raw` | sootmark-disk 0.5.0, ntfs 0.4.0 | sootmark-disk equals TSK on every file except two known differences (a hard link's second name is not listed; `$BadClus:$Bad` is read at full size as zeros where `icat` reads 0 bytes). **ntfs returns wrong bytes for LZNT1-compressed files, `$Boot` and the shadow copy store files** |
| Shadow copies: dfVFS `vss.raw`, both stores | sootmark-vss 0.1.0, vsc-core 0.2.2 | sootmark-vss equals libvshadow on both stores (no problems reported); **vsc-core gives a wrong view of store 1** |
| Memory: listing a generated 1 GB volume of 200,000 small files with sootmark-disk | | 440 MB peak RSS, 6.4 s (GNU time) |

Not used, and why: `vshadow` and `evidencefs` are AGPL; libvshadow and the other libyal libraries
are LGPL C libraries (WLP is a single static Rust binary); `keramics` was an experimental
pre-release at the time and was not tested.
