local ffi = require("ffi")
local Assembler = require("moondust")
local R = Assembler.Registers

local x, y, z = 10.5, 23, 123
print(math.sqrt(x * x + y * y + z * z))

local input = ffi.new("double[3]", x, y, z)
local output = ffi.new("double[1]", 0)

local a = Assembler()

do
	a:movsd(R.xmm0, R(a:address(input + 0)))
	a:movsd(R.xmm1, R(a:address(input + 1)))
	a:movsd(R.xmm2, R(a:address(input + 2)))

	a:mulsd(R.xmm0, R.xmm0)
	a:mulsd(R.xmm1, R.xmm1)
	a:mulsd(R.xmm2, R.xmm2)

	a:addsd(R.xmm0, R.xmm1)
	a:addsd(R.xmm0, R.xmm2)

	a:sqrtsd(R.xmm0, R.xmm0)

	a:movsd(R(a:address(output)), R.xmm0)

	a:ret()
end

local func = a:build("void (*)()")

func()

print(output[0])
