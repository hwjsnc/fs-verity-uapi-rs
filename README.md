# fs_verity_uapi

The fs_verity_uapi crate provides bindings to part of the Linux kernel's [fs-verity](https://docs.kernel.org/filesystems/fsverity.html) user space API.

When fs-verity is enabled on a file, the kernel builds a Merkle tree of hashes based on the file's content, persists that tree to disk, and makes the file permanently read-only.
If the file is read afterwards, the kernel recomputes the content hash whenever any part of the file is paged into cache from the underlying storage and checks it against the Merkle tree on disk.
If there's a mismatch, the read fails.

This protects the file against unintentional modification and silent disk bitrot.
It doesn't protect against bitrot in main memory or against malicious modification.
(The kernel userspace API supports signing the Merkle tree to protect against malicious modification on disk, but that part of the API is not available in this crate.)

## Usage

```
use fs_verity_uapi::{fs_verity_enable, fs_verity_measure, HashAlg, HashAlgValue};

std::fs::write("verity-file.txt", "hello, world\n")?;

// enable fs-verity on the file
let f = std::fs::File::open("verity-file.txt")?;
fs_verity_enable(
    &f,   // file descriptor
    4096, // block size
    HashAlg::Sha256,
    &[],  // optional salt
)?;

// read the digest back
let f = std::fs::File::open("verity-file.txt")?;
let digest = fs_verity_measure(&f)?;

assert_eq!(digest, HashAlgValue::Sha256([0x8b, 0x17, 0x4f, 0x1e, 0xc5, 0x8f, 0x60, 0x7d, 0xf2, 0x73, 0x86, 0xa4, 0x48, 0x5c, 0x66, 0x91, 0x32, 0x51, 0xda, 0x99, 0xaf, 0x62, 0x8e, 0x87, 0xdd, 0x62, 0x96, 0x8c, 0xdd, 0xd6, 0xbb, 0xc1]));

Ok::<(), Box<dyn std::error::Error>>(())
```

## Prerequisites

If you want to enable fs-verity on a file descriptor with `fs_verity_enable`, ensure that the following conditions are met:

- You must use a non-ancient kernel version.
- The file must be a regular file on a supported filesystem (e.g. btrfs or ext4 with the "verity" option).
- The file must not be verity-enabled already.
- The process must have write access permission for the file.
- The file must not opened for writing by any process, including the calling process.
- As of kernel version 7.3, the `salt` must be 32 bytes or shorter. An empty salt is fine, too.
- As of kernel version 7.3, the `block_size` argument must be a power of two between 1024 and min(page size, file system block size).
  In all likelihood the allowed values are: 1024, 2048, and 4096.

For further details and current information, the previously mentioned [official fs-verity documentation](https://docs.kernel.org/filesystems/fsverity.html).

## Alternatives

<https://docs.rs/fs-verity/latest/fs_verity/> provides similar kernel bindings and a user-space-only implementation, but needs many more dependencies than this crate.
