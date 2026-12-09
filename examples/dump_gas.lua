-- this requires GNU binutils (as and objdump) and, for dump_c, a C compiler (set CC to choose one)
local gas = require("moondust.gas")
local Assembler = require("moondust")
local R = Assembler.Registers

print("single line:")
print((gas.dump_asm("mov [rax + 4], eax")))
print("multiple lines:")
print((gas.dump_asm([[
	mov eax, 4
	mov ebx, 1
	mov ecx, edi
	mov edx, eax
	int 0x80
	mov eax, 1
	mov ebx, 0
	int 0x80
]])))
print((gas.dump_asm("push 0")))

print("compare moondust with gas:")
local a = Assembler()
a:mov(R.rax, R.rcx)
a:add(R.r12 + R.r9 * 8 + 16, R.rax)
a:movsd(R.xmm8, R.rbp - 8)
a:ret()
local str, ok = gas.dump_asm(
	[[
	mov rax, rcx
	add [r12 + r9*8 + 16], rax
	movsd xmm8, [rbp - 8]
	ret
]],
	a:compile()
)
print(str)
print(ok and "identical" or "different")

print("C:")
local ok, err = pcall(function()
	print((gas.dump_c([[
int add(int a, int b) {
	return a + b;
}
]])))
end)

if not ok then print(err) end
