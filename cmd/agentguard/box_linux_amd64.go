package main

const auditArch = 0xc000003e

// setpgid, setsid, ptrace, process_vm_readv, process_vm_writev, add_key, request_key, keyctl,
// bpf, perf_event_open, mount, umount2, pivot_root, userfaultfd,
// open_by_handle_at, io_uring (3), pidfd_getfd, open_tree, move_mount, fsopen,
// fsconfig, fsmount, mount_setattr
var deniedCalls = []uint32{109, 112, 101, 310, 311, 248, 249, 250, 321, 298, 165, 166, 155, 323, 304, 425, 426, 427, 438, 428, 429, 430, 431, 432, 442}
