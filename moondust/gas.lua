-- helpers for inspecting machine code with GNU binutils (as, objdump) and a C compiler
-- useful for comparing what moondust generates with what the system assembler generates
local gas = {}

local function trim(str)
	return (str:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function hex(bytes)
	return (bytes:gsub(".", function(c)
		return ("%02X "):format(c:byte())
	end):gsub(" $", ""))
end

local function run(cmd)
	local ok = os.execute(cmd .. " > /dev/null 2>&1")
	return ok == true or ok == 0
end

local function write_file(path, str)
	local f = assert(io.open(path, "wb"))
	f:write(str)
	f:close()
end

-- parses objdump output into {address = "0", bytes = "\x48\x89\xc8", guess = "mov rax, rcx"}
local function parse_objdump(output)
	local tbl = {}

	for line in output:gmatch("[^\n]+") do
		local address, bytes, guess = line:match("^%s*(%x+):%s+(%x%x[%x ]-)%s%s+(%S.*)$")

		if address then
			local bin = bytes:gsub("%s", ""):gsub("%x%x", function(h)
				return string.char(tonumber(h, 16))
			end)
			guess = trim(guess:gsub("%s+#.*$", ""):gsub(",", ", "):gsub("%s+", " "))
			table.insert(tbl, {address = address, bytes = bin, guess = guess})
		end
	end

	return tbl
end

local function objdump(path, raw)
	local cmd

	if raw then
		cmd = "objdump -M intel --insn-width=16 -b binary -m i386:x86-64 -D " .. path
	else
		cmd = "objdump -M intel --insn-width=16 -d " .. path
	end

	local f = assert(io.popen(cmd))
	local output = f:read("*a")
	f:close()
	return parse_objdump(output)
end

local function with_temp(func)
	local tmp = os.tmpname()
	local res = {pcall(func, tmp)}

	for _, ext in ipairs({"", ".s", ".c", ".o", ".bin"}) do
		os.remove(tmp .. ext)
	end

	if not res[1] then return nil, res[2] end

	return unpack(res, 2)
end

-- assembles intel syntax assembly, ie "mov rax, rcx; ret"
function gas.asm_to_table(code)
	return with_temp(function(tmp)
		write_file(tmp .. ".s", ".intel_syntax noprefix\n" .. code:gsub("; ", "\n") .. "\n")

		if not run(("as --64 -o %s.o %s.s"):format(tmp, tmp)) then
			error("failed to assemble:\n" .. code)
		end

		return objdump(tmp .. ".o")
	end)
end

-- disassembles raw machine code, ie the output of Assembler:compile()
function gas.bin_to_table(bin)
	return with_temp(function(tmp)
		write_file(tmp .. ".bin", bin)
		return objdump(tmp .. ".bin", true)
	end)
end

-- compiles C code with $CC (cc by default)
function gas.c_to_table(code, flags)
	return with_temp(function(tmp)
		local cc = os.getenv("CC") or "cc"
		write_file(tmp .. ".c", code)

		if not run(("%s -c %s -o %s.o %s.c"):format(cc, flags or "-O2", tmp, tmp)) then
			error("failed to compile C code with " .. cc .. " (set CC to choose a compiler)")
		end

		return objdump(tmp .. ".o")
	end)
end

-- formats a table from the *_to_table functions, compare can be another such table or
-- a string of bytes and mismatching instructions are marked
function gas.format_table(tbl, compare)
	if type(compare) == "string" then compare = gas.bin_to_table(compare) end

	local longest = 0

	for _, data in ipairs(tbl) do
		longest = math.max(longest, #data.guess)
	end

	local out = {}
	local ok = true

	for i, data in ipairs(tbl) do
		local line = ("%4s: %-" .. longest .. "s : %s"):format(data.address, data.guess, hex(data.bytes))

		if compare then
			local other = compare[i]

			if not other or other.bytes ~= data.bytes then
				ok = false
				line = line .. "  << DIFF, got " .. (other and (other.guess .. " : " .. hex(other.bytes)) or "nothing")
			end
		end

		table.insert(out, line)
	end

	if compare and #compare > #tbl then
		ok = false

		for i = #tbl + 1, #compare do
			table.insert(out, "extra: " .. compare[i].guess .. " : " .. hex(compare[i].bytes))
		end
	end

	return table.concat(out, "\n"), ok
end

function gas.dump_asm(code, compare)
	return gas.format_table(assert(gas.asm_to_table(code)), compare)
end

function gas.dump_bin(bin, compare)
	return gas.format_table(assert(gas.bin_to_table(bin)), compare)
end

-- code without function definitions is treated as statements and wrapped in main
function gas.dump_c(code, flags)
	if not code:find("%)%s*{") then
		code = "#include <stdio.h>\n\nint main(int argc, char *argv[]) {\n" .. code .. "\nreturn 0;\n}\n"
	end

	return gas.format_table(assert(gas.c_to_table(code, flags)))
end

return gas
