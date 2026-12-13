.syntax unified
.cpu cortex-m4
.thumb

.section .image2.table,"a",%progbits
.word stage2_entry
.word stage2_entry
.ascii "RTKWin\0\377"
.word 0x00010000
.word 0x01018195
.word 0
.word 0

.section .low.entry,"ax",%progbits
.global stage2_entry
.type stage2_entry,%function
.thumb_func
stage2_entry:
    mrs r0, primask
    cpsid i
    ldr r1, =__resident_load
    ldr r2, =__resident_start
    ldr r3, =__resident_end
1:  cmp r2, r3
    bhs 2f
    ldr r12, [r1], #4
    str r12, [r2], #4
    b 1b
2:  ldr r1, =__state_start
    ldr r2, =__state_end
    movs r3, #0
3:  cmp r1, r2
    bhs 4f
    str r3, [r1], #4
    b 3b
4:  mov r1, sp
    mov r12, sp
    bic r12, r12, #7
    mov sp, r12
    mov r2, lr
    ldr r3, =stage2_start
    dsb
    isb
    bx r3
.size stage2_entry, .-stage2_entry
.ltorg

.section .text.launch_oem,"ax",%progbits
.global stage2_launch_oem
.type stage2_launch_oem,%function
.thumb_func
stage2_launch_oem:
    mov lr, r2
    msr msp, r1
    msr primask, r0
    ldr r3, =0x100076f9
    dsb
    isb
    bx r3
.size stage2_launch_oem, .-stage2_launch_oem
.ltorg
