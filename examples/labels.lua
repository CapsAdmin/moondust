local Assembler = require("moondust")

local func = Assembler.assemble(function()
	local msg = "hello world!\n"
	local STDOUT_FILENO = 1
	local WRITE = jit.os == "Linux" and 1 or 0x2000004
	local i = r10

	mov(i, rdi)

	label("loop") do
		mov(rax, WRITE)
		mov(rdi, STDOUT_FILENO)
		mov(rsi, address(msg))
		mov(rdx, #msg)
		syscall()
		inc(i)

		cmp(i, 10)
		jne("loop")
	end

	jmp("no!")
		mov(rax, 777)
	label("no!")

	-- yes!
	mov(rax, 1337)

	ret()
end, "uint64_t (*)(uint64_t)")

print(tonumber(func(0)))
