/* One assembly string for Rust global_asm! and C __asm__. Nilix enters
 * without a return address. Align before CALL so the body sees RSP%16=8. */
".pushsection .text._start,\"ax\",@progbits\n\
.globl _start\n\
.type _start,@function\n\
_start:\n\
    andq $-16, %rsp\n\
    call nilix_main\n\
    ud2\n\
.size _start, .-_start\n\
.popsection\n"
