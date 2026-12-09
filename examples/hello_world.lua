local Assembler = require("moondust")

local func = Assembler.assemble(function()
	local msg = "hello world!\n"
	local STDOUT_FILENO = 1
	local WRITE = jit.os == "Linux" and 1 or 0x2000004

	mov(rax, WRITE)
	mov(rdi, STDOUT_FILENO)
	mov(rsi, address(msg))
	mov(rdx, #msg)
	syscall()

	ret()
end, "void (*)()")

func()
