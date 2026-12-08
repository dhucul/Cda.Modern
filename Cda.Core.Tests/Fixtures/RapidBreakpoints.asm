; Fixed Windows x64 regression target. Ship the PE alongside this source so
; running dotnet test only requires the .NET SDK. Rebuild from an x64 VS tools prompt:
; ml64 /c RapidBreakpoints.asm
; link RapidBreakpoints.obj kernel32.lib /entry:FixtureStart /subsystem:console /nodefaultlib /out:RapidBreakpoints.exe /export:CallA /export:CallB /export:GateA /export:GateB /export:MarkerA /export:MarkerB
option casemap:none
EXTERN __imp_Sleep:QWORD
EXTERN __imp_ExitProcess:QWORD
.data
hitsA DWORD 0
hitsB DWORD 0
.code
FixtureStart PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov ecx, 600
    call QWORD PTR [__imp_Sleep]
    mov ebx, 180
batch:
    mov esi, 1024
iteration:
    lea rax, TestFallThrough
    call rax
    lea rax, TestTaken
    call rax
    dec esi
    jnz iteration
    mov ecx, 10
    call QWORD PTR [__imp_Sleep]
    dec ebx
    jnz batch
    mov ecx, 1
    cmp hitsA, 184320
    jne finish
    cmp hitsB, 184320
    jne finish
    xor ecx, ecx
finish:
    call QWORD PTR [__imp_ExitProcess]
FixtureStart ENDP

TestFallThrough PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    xor eax, eax
    test eax, eax
PUBLIC GateA
GateA LABEL NEAR
    jne short doneA
    lea rax, MarkerA
PUBLIC CallA
CallA LABEL NEAR
    call rax
doneA:
    add rsp, 40
    ret
TestFallThrough ENDP
TestTaken PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    xor eax, eax
    test eax, eax
PUBLIC GateB
GateB LABEL NEAR
    je short enterB
    jmp short doneB
enterB:
    lea rax, MarkerB
PUBLIC CallB
CallB LABEL NEAR
    call rax
doneB:
    add rsp, 40
    ret
TestTaken ENDP
MarkerA PROC
    inc hitsA
    ret
MarkerA ENDP
MarkerB PROC
    inc hitsB
    ret
MarkerB ENDP
END
