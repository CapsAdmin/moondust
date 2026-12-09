local Assembler = require("moondust")
local R = Assembler.Registers

local a = Assembler()

do
	local msg = "hello world!\n"
	local STDOUT_FILENO = 1
	local WRITE = jit.os == "Linux" and 1 or 0x2000004

	a:mov(R.rax, WRITE)
	a:mov(R.rdi, STDOUT_FILENO)
	a:mov(R.rsi, a:address(msg))
	a:mov(R.rdx, #msg)
	a:syscall()

	a:ret()
end

local func = a:build("void (*)()")

func()
