package main

const auditArch = 0xc00000b7

// The same calls as in box_linux_amd64.go.
var deniedCalls = []uint32{154, 157, 117, 270, 271, 217, 218, 219, 280, 241, 40, 39, 41, 282, 265, 425, 426, 427, 438, 428, 429, 430, 431, 432, 442}
