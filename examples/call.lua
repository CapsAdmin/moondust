local Assembler = require("moondust")
local memory = require("moondust.memory")
local R = Assembler.Registers

local a = Assembler()

do
	local msg = "hello world!"

	-- keeps the stack 16 byte aligned for the call
	a:push(R.rbp)
	a:mov(R.rbp, R.rsp)

	a:mov(R.rdi, a:address(msg))
	a:call(memory.address_of_library_function("puts"))

	a:pop(R.rbp)
	a:ret()
end

local func = a:build("void (*)()")

func()
