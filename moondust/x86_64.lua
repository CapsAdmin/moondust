-- moondust x64 assembler
local NO_BASE = 5
local RIP_RELATIVE = 5
local scale_bits = {[1] = 0x00, [2] = 0x40, [4] = 0x80, [8] = 0xC0}
return function(Assembler)
	do -- registers
		local reginfo = {}

		for i, name in ipairs({"ax", "cx", "dx", "bx", "sp", "bp", "si", "di"}) do
			local reg_index = i - 1
			reginfo["r" .. name] = {
				bits = 64,
				is_extended = false,
				i = reg_index,
			}
			reginfo["r" .. (reg_index + 8)] = {
				bits = 64,
				is_extended = true,
				i = reg_index,
			}
			reginfo["k" .. i] = {
				bits = 64,
				is_extended = false,
				i = reg_index,
				class = "mask",
			}
			reginfo["e" .. name] = {
				bits = 32,
				is_extended = false,
				i = reg_index,
			}
			reginfo["r" .. (reg_index + 8) .. "d"] = {
				bits = 32,
				is_extended = true,
				i = reg_index,
			}
		end

		-- 8-bit registers, spl/bpl/sil/dil need a REX prefix to not be encoded as ah/ch/dh/bh
		for i, name in ipairs({"al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"}) do
			reginfo[name] = {
				bits = 8,
				is_extended = false,
				i = i - 1,
				needs_rex = i > 4 or nil,
			}
			reginfo["r" .. (i + 7) .. "b"] = {
				bits = 8,
				is_extended = true,
				i = i - 1,
			}
		end

		local function create_register_family(prefix, bits, count, options)
			for i = 0, count - 1 do
				local name = prefix .. i
				reginfo[name] = {
					bits = bits,
					is_extended = i > 7,
					i = i % 8,
					class = options.class,
					width = options.width,
				}
			end
		end

		create_register_family("xmm", 128, 16, {class = "simd", width = 128})
		reginfo.rip = {bits = 64, rip = true, class = "ip", i = 5}

		local function validate_register_name(reg_name)
			if not reginfo[reg_name] then
				error(reg_name .. " is not a valid register", 2)
			end
		end

		local Register = {}
		Register.__index = Register

		function Register:pure_displacement()
			return self.indirect and
				self.disp and
				not self.reg and
				not self.base and
				not self.index
		end

		function Register:is_indirect()
			return self.indirect or self.index or self.scale or self.base or self.rip
		end

		function Register:__tostring()
			if self.reg then
				if self.indirect then
					if self.disp then
						return "[" .. self.reg .. " " .. (
								self.disp >= 0 and
								"+" or
								"-"
							) .. " " .. math.abs(self.disp) .. "]"
					end

					return "[" .. self.reg .. "]"
				end

				return self.reg
			end

			local str = "["

			if self.base then str = str .. self.base end

			if self.index then
				if self.base then str = str .. " + " end

				str = str .. self.index
			end

			if self.scale then str = str .. "*" .. self.scale end

			if self.disp and str == "[" then
				-- pure displacement
				str = str .. ("0x%x"):format(self.disp)
			elseif self.disp then
				str = str .. " " .. (
						self.disp >= 0 and
						"+" or
						"-"
					) .. " " .. (
						type(self.disp) == "cdata" and
						(
							"%p"
						):format(self.disp) or
						math.abs(self.disp)
					)
			end

			str = str .. "]"
			return str
		end

		local function copy(self)
			local new = {}

			for k, v in pairs(self) do
				new[k] = v
			end

			return new
		end

		function Register:__mul(scale)
			local new = copy(self)
			new.indirect = true
			new.reg = nil
			new.index = self.reg or self.index
			new.scale = scale
			return Register.new(new)
		end

		function Register:__add(other)
			local new = copy(self)
			new.indirect = true
			new.reg = nil

			if type(other) == "number" then
				if self.rip then
					local new = copy(self)
					new.disp = other
					return Register.new(new)
				elseif self.index then
					-- We already have an index operation, just add displacement
					new.disp = other
				else
					-- Simple base + displacement
					new.reg = self.reg
					new.disp = other
					new.base = self.reg or self.base
				end
			else
				-- Handle register addition
				if self.index then
					-- If we already have an index, preserve it and add base
					new.base = other.reg
				else
					if other.scale then
						-- If other has scale, it's an index operation
						new.base = self.reg
						new.index = other.index
						new.scale = other.scale
					else
						-- Simple base + index
						new.base = self.reg
						new.index = other.reg
					end
				end
			end

			return Register.new(new)
		end

		function Register:__sub(other)
			return self:__add(-other)
		end

		do -- sized memory operands, ie (R.rsi + 4):byte() is byte ptr [rsi + 4]
			local size_names = {[8] = "byte", [16] = "word", [32] = "dword", [64] = "qword"}

			for bits, name in pairs(size_names) do
				Register[name] = function(self)
					local new = copy(self)
					new.indirect = true
					new.size = bits
					return Register.new(new)
				end
			end

			local format = Register.__tostring

			function Register:__tostring()
				if self.size and self:is_indirect() then
					return size_names[self.size] .. " " .. format(self)
				end

				return format(self)
			end
		end

		function Register:memory_address()
			local new = copy(self)
			new.indirect = true
			return Register.new(new)
		end

		function Register.new(val)
			if tonumber(val) then
				return setmetatable({disp = val, indirect = true}, Register)
			elseif type(val) == "string" then
				validate_register_name(val)
				local new = {reg = val}

				for k, v in pairs(reginfo[val]) do
					new[k] = v
				end

				assert(type(new.i) == "number", "Register index must be a number")
				return setmetatable(new, Register)
			elseif type(val) == "table" then
				local new = {}

				if val.indirect and val.disp and not (val.reg or val.base or val.index) then
					new.i = 0

					for k, v in pairs(val) do
						new[k] = v
					end

					return setmetatable(new, Register)
				end

				for _, key in ipairs({"reg", "index", "base"}) do
					if val[key] then
						validate_register_name(val[key])
						new[key] = val[key]

						for k, v in pairs(reginfo[val[key]]) do
							if not new[k] then new[k] = v end
						end
					end
				end

				for k, v in pairs(val) do
					if k ~= "reg" and k ~= "index" and k ~= "base" then new[k] = v end
				end

				for _, key in ipairs({"reg", "index", "base"}) do
					if new[key] then
						assert(type(new.i) == "number", "Register index must be a number")
						return setmetatable(new, Register)
					end
				end

				error("Table must contain at least one valid register reference", 2)
			end

			error("Invalid register specification: " .. tostring(val), 2)
		end

		Assembler.Register = Register
		Assembler.Registers = {}

		for name, info in pairs(reginfo) do
			Assembler.Registers[name] = Register.new(name)
		end

		setmetatable(
			Assembler.Registers,
			{
				__index = function(_, key)
					error("Invalid register: " .. tostring(key), 2)
				end,
				__call = function(_, val)
					return Register.new(val)
				end,
			}
		)
	end

	local R = Assembler.Registers

	do
		local ctx
		local Instruction = {}
		Instruction.__index = Instruction

		function Instruction:prefix(what)
			self.ctx.prefix = self.ctx.prefix or {}

			for i, v in ipairs(self.ctx.prefix) do
				if v == what then return end
			end

			table.insert(self.ctx.prefix, what)
			return self
		end

		function Instruction:wide_mode()
			return self:prefix("rex_w")
		end

		function Instruction:extend_modrm_reg()
			return self:prefix("rex_r")
		end

		function Instruction:extend_sib_index()
			return self:prefix("rex_x")
		end

		function Instruction:extend_modrm_rm()
			return self:prefix("rex_b")
		end

		function Instruction:opcode(...)
			self.ctx.opcode = {...}
			return self
		end

		function Instruction:modrm_mode(v)
			self.ctx.modrm = self.ctx.modrm or {}
			self.ctx.modrm.mode = v
			return self
		end

		function Instruction:modrm_reg(v)
			self.ctx.modrm = self.ctx.modrm or {}
			self.ctx.modrm.reg = v
			return self
		end

		function Instruction:opcode_ext(v)
			self.ctx.modrm = self.ctx.modrm or {}
			self.ctx.modrm.reg = v
			return self
		end

		function Instruction:modrm_rm(v)
			self.ctx.modrm = self.ctx.modrm or {}
			self.ctx.modrm.rm = v
			return self
		end

		Instruction.extend_sib_base = Instruction.extend_modrm_rm
		Instruction.extend_opcode_reg = Instruction.extend_modrm_rm

		function Instruction:modrm_use_sib()
			self.ctx.modrm = self.ctx.modrm or {}
			self.ctx.modrm.rm = 4
			return self
		end

		function Instruction:sib_scale(v)
			self.ctx.sib = self.ctx.sib or {}
			self.ctx.sib.scale = v
			return self
		end

		function Instruction:sib_reg(v)
			self.ctx.sib = self.ctx.sib or {}
			self.ctx.sib.index = v
			return self
		end

		function Instruction:sib_base(v)
			self.ctx.sib = self.ctx.sib or {}
			self.ctx.sib.base = v
			return self
		end

		function Instruction:displace(num)
			self.ctx.disp = num
			return self
		end

		function Instruction:imm(num)
			self.ctx.imm = num
			return self
		end

		function Instruction:imm8(num)
			self.ctx.imm8 = num
			return self
		end

		function Instruction:imm32(num)
			self.ctx.imm32 = num
			return self
		end

		-- reg: register placed in ModRM.reg, or a number (opcode extension)
		-- rm: register or memory operand placed in ModRM.rm
		-- sets self.size to the operand size in bits, which instructions use to pick 8-bit opcodes
		-- flags set on the instruction before calling:
		--   allow_simd: xmm registers are allowed and the instruction checks operand sizes itself
		--   default64: the instruction defaults to 64-bit operand size (call, jmp), so no REX.W
		--   mixed_size: reg and rm may have different sizes (movzx, lea), the size is the size of reg
		function Instruction:setup_operands(reg, rm)
			local rm_indirect = rm:is_indirect()

			if self.allow_simd then
				local sized = type(reg) == "table" and reg or rm

				if sized.bits == 64 then self:wide_mode() end

				self.size = sized.bits
			else
				if (type(reg) == "table" and reg.class) or (not rm_indirect and rm.class) then
					error("simd registers cannot be used with this instruction", 3)
				end

				local size = type(reg) == "table" and reg.bits or nil
				local rm_size = rm_indirect and rm.size or (not rm_indirect and rm.bits) or nil

				if size and rm_size and size ~= rm_size and not self.mixed_size then
					error("operand size mismatch between " .. tostring(reg) .. " and " .. tostring(rm), 3)
				end

				size = size or rm_size or 64

				if size == 16 then
					error("16-bit operations are not supported, word() is only for movzx and movsx", 3)
				end

				if size == 64 and not self.default64 then self:wide_mode() end

				if (type(reg) == "table" and reg.needs_rex) or (not rm_indirect and rm.needs_rex) then
					self:prefix("rex")
				end

				self.size = size
			end

			if type(reg) == "table" then
				if reg.is_extended then self:extend_modrm_reg() end

				self:modrm_reg(reg.i)
			else
				self:modrm_reg(reg)
			end

			if not rm:is_indirect() then
				if rm.is_extended then self:extend_modrm_rm() end

				self:modrm_mode("direct")
				self:modrm_rm(rm.i)
				return self
			end

			if type(rm.disp) == "cdata" then
				error("64-bit displacement " .. tostring(rm) .. " cannot be encoded in ModR/M", 2)
			end

			if rm.rip then
				self:modrm_mode("indirect")
				self:modrm_rm(RIP_RELATIVE)
				self:displace(rm.disp or 0)
				return self
			end

			local base = rm.base or rm.reg
			local index = rm.index and R[rm.index]

			if index then
				if index.class or index.bits == 8 then
					error("only 32 and 64-bit general purpose registers can be used for addressing", 3)
				end

				if index.i == 4 and not index.is_extended then
					error("Cannot use RSP as SIB index register", 2)
				end

				if index.is_extended then self:extend_sib_index() end
			end

			if not base then
				-- [index*scale + disp32] or [disp32]
				self:modrm_mode("indirect")
				self:modrm_use_sib()
				self:sib_scale(index and rm.scale or 1)
				self:sib_reg(index and index.i)
				self:sib_base(NO_BASE)
				self:displace(rm.disp or 0)
				return self
			end

			base = R[base]

			if base.class or base.bits == 8 then
				error("only 32 and 64-bit general purpose registers can be used for addressing", 3)
			end

			if base.bits == 32 then self:prefix("address_size_override") end

			if base.is_extended then self:extend_modrm_rm() end

			local disp = rm.disp or 0

			-- rbp/r13 as base cannot use mod 00, that encoding means rip/no base
			if disp == 0 and base.i ~= 5 then
				self:modrm_mode("indirect")
			elseif disp >= -128 and disp <= 127 then
				self:modrm_mode("indirect8")
				self:displace(disp)
			else
				self:modrm_mode("indirect32")
				self:displace(disp)
			end

			-- rsp/r12 as base, or any index, requires a SIB byte
			if index or base.i == 4 then
				self:modrm_use_sib()
				self:sib_scale(index and rm.scale or 1)
				self:sib_reg(index and index.i)
				self:sib_base(base.i)
			else
				self:modrm_rm(base.i)
			end

			return self
		end

		function Instruction:encode()
			return self.asm:emit_instruction(self.ctx)
		end

		function Assembler:ins()
			return setmetatable({ctx = {}, asm = self}, Instruction)
		end

		function Assembler:opcode(...)
			self:ins():opcode(...):encode()
		end
	end

	do
		local function table_has_value(tbl, key)
			for i, v in ipairs(tbl) do
				if v == key then return true end
			end

			return false
		end

		local function prefix(prefixes)
			local out = {}
			local legacy_prefixes = {
				{
					lock = 0xf0,
					repne = 0xf2,
					repe = 0xf3,
				},
				{
					cs_segment_override = 0x2E,
					ss_segment_override = 0x36,
					ds_segment_override = 0x3E,
					es_segment_override = 0x26,
					fs_segment_override = 0x64,
					gs_segment_override = 0x65,
					branch_not_taken = 0x2E,
					branch_taken = 0x3E,
				},
				{
					operand_size_override = 0x66,
				},
				{
					address_size_override = 0x67,
				},
			}

			for _, group in ipairs(legacy_prefixes) do
				for key, byte in pairs(group) do
					if table_has_value(prefixes, key) then
						local done

						for _, prefix in ipairs(prefixes) do
							local byte = group[prefix]

							if byte then
								table.insert(out, byte)
								done = prefix

								break
							end
						end

						if done then
							for _, prefix in ipairs(prefixes) do
								if prefix ~= done then
									local byte = group[prefix]

									if byte then
										local other_keys = {}

										for key in pairs(group) do
											if key ~= done then table.insert(other_keys, key) end
										end

										error(done .. " cannot coexist with " .. table.concat(other_keys, ", "))
									end
								end
							end
						end

						break
					end
				end
			end

			local rex_byte = 0x40
			local rex_flags = {
				rex_w = 0x08,
				rex_r = 0x04,
				rex_x = 0x02,
				rex_b = 0x01,
			}

			for flag, bitmask in pairs(rex_flags) do
				if table_has_value(prefixes, flag) then rex_byte = bit.bor(rex_byte, bitmask) end
			end

			-- a bare REX prefix is needed to address spl, bpl, sil and dil
			if rex_byte ~= 0x40 or table_has_value(prefixes, "rex") then table.insert(out, rex_byte) end

			return unpack(out)
		end

		local function opcode(...)
			local len = select("#", ...)
			assert(len >= 1 and len <= 3, "opcode must be 1-3 bytes")
			return ...
		end

		local map = {
			indirect = 0b00000000,
			indirect8 = 0b01000000,
			indirect32 = 0b10000000,
			direct = 0b11000000,
		}
		local valid_scales = {[1] = true, [2] = true, [4] = true, [8] = true}

		local function validate_scale(scale)
			if not scale then return end

			if not valid_scales[scale] then
				error("Invalid scale value: " .. tostring(scale) .. ". Must be 1, 2, 4, or 8", 2)
			end
		end

		local function modrm(mode, reg, rm)
			assert(reg >= 0 and reg <= 7, "reg must be between 0 and 7")
			assert(rm >= 0 and rm <= 7, "rm must be between 0 and 7")
			assert(map[mode], "invalid ModR/M mode: ", mode)
			local byte = map[mode] -- mod bits 0b**000000
			byte = bit.bor(byte, bit.lshift(reg, 3)) -- reg bits 0b00***000
			byte = bit.bor(byte, rm) -- R/M bits 0b00000***
			return byte
		end

		local scale_bits = {[1] = 0b00000000, [2] = 0b01000000, [4] = 0b10000000, [8] = 0b11000000}

		-- index 4 means "no index" unless REX.X is set, in which case it is r12
		local function sib(scale, index, base, rex_x)
			validate_scale(scale)

			if index == 4 and not rex_x then
				error("Cannot use RSP as SIB index register, use nil for no index", 3)
			end

			assert(index == nil or index >= 0 and index <= 7, "index register must be between 0 - 7")
			assert(base >= 0 and base <= 7, "base register must be between 0 - 7")
			local byte = scale_bits[scale] or 0 -- scale bits 0b**000000
			byte = bit.bor(byte, bit.lshift(index or 4, 3)) -- index bits 0b00***000
			byte = bit.bor(byte, base) -- base bits 0b00000***
			return byte
		end

		local SIB_INDICATOR = 4
		local RIP_RELATIVE = 5

		local function validate_displacement(disp)
			if disp == nil then return end

			if type(disp) == "number" then return end

			if type(disp) == "cdata" and tonumber(disp) then return end

			error("Displacement must be a number, got: " .. type(disp), 2)
		end

		function Assembler:emit_instruction(info)
			if info.prefix then self:emit(prefix(info.prefix)) end

			if info.opcode then self:emit(opcode(unpack(info.opcode))) end

			local mode

			if info.modrm then
				mode = info.modrm.mode

				if mode ~= "direct" and not info.sib and info.modrm.rm == SIB_INDICATOR then
					error("SIB required", 2)
				end

				if not info.disp then
					if mode == "indirect8" then
						error("8-bit displacement required", 2)
					elseif mode == "indirect32" then
						error("32-bit displacement required", 2)
					end

					if mode == "indirect" then
						if info.modrm.rm == RIP_RELATIVE then
							error("32-bit displacement required for rip-relative addressing", 2)
						end
					end

					if mode == "direct" or mode == "indirect" then
						if info.sib and info.sib.base == NO_BASE then
							error("32-bit displacement required for displacement-only addressing", 2)
						end
					end
				end

				self:emit(modrm(info.modrm.mode, info.modrm.reg, info.modrm.rm))
			end

			if info.sib then
				local rex_x = info.prefix and table_has_value(info.prefix, "rex_x")
				self:emit(sib(info.sib.scale, info.sib.index, info.sib.base, rex_x))
			end

			if info.disp then
				local num = info.disp
				validate_displacement(num)
				local signed = true
				local bits = 8

				if
					mode == "indirect32" or
					(
						mode == "indirect" and
						(
							info.modrm.rm == 5 or
							(
								info.sib and
								info.sib.base == 5
							)
						)
					)
				then
					bits = 32
				end

				if type(num) == "cdata" then bits = 64 end

				self:emit_number(num, bits, signed)
			end

			if info.imm then
				local n = info.imm

				if n >= -128 and n <= 127 then
					self:emit_i8(n)
				elseif n >= -32768 and n <= 32767 then
					self:emit_i32(n)
				else
					error("Invalid immediate value: " .. tostring(n))
				end
			elseif info.imm8 then
				self:emit_i8(info.imm8)
			elseif info.imm32 then
				self:emit_i32(info.imm32)
			end
		end
	end

	local function is_imm(v)
		return type(v) == "number" or (type(v) == "cdata" and tonumber(v) ~= nil)
	end

	local function check_imm32(n)
		local num = tonumber(n)

		if num < -2147483648 or num > 2147483647 then
			error("immediate " .. tostring(n) .. " does not fit in a signed 32-bit integer", 3)
		end

		return num
	end

	-- accepts signed and unsigned bytes, returns the signed equivalent
	local function check_imm8(n)
		local num = tonumber(n)

		if num < -128 or num > 255 then
			error("immediate " .. tostring(n) .. " does not fit in a byte", 3)
		end

		return num > 127 and num - 256 or num
	end

	-- memory operands are 64-bit unless sized with byte(), dword(), ...
	local function operand_size(op)
		if op:is_indirect() then return op.size or 64 end

		return op.bits
	end

	-- al, eax or rax, which have shorter encodings for some instructions
	local function is_accumulator(op)
		return not op:is_indirect() and op.i == 0 and not op.is_extended and not op.class
	end

	-- 64-bit absolute addresses cannot be encoded in ModR/M, so load them into r11 (caller saved, not an argument register)
	local function absolute_to_r11(self, op, other)
		if type(op) == "table" and op:pure_displacement() and type(op.disp) == "cdata" then
			if type(other) == "table" and (other.reg == "r11" or other.base == "r11" or other.index == "r11") then
				error("r11 is used as a temporary for 64-bit absolute addresses and cannot be an operand", 3)
			end

			self:mov(R.r11, op.disp)
			local mem = R.r11:memory_address()
			mem.size = op.size
			return mem
		end

		return op
	end

	function Assembler:mov(dst, src, signed)
		local ins = self:ins()

		if is_imm(src) and dst:is_indirect() then
			-- Immediate to memory (imm32 is sign extended for 64-bit)
			dst = absolute_to_r11(self, dst)
			ins:setup_operands(0, dst)

			if ins.size == 8 then
				ins:opcode(0xC6)
				ins:imm8(check_imm8(src))
			else
				ins:opcode(0xC7)
				ins:imm32(check_imm32(src))
			end

			ins:encode()
			return
		elseif is_imm(src) then
			-- Immediate to register
			if dst.is_extended then ins:extend_opcode_reg() end

			if dst.needs_rex then ins:prefix("rex") end

			if dst.bits == 8 then
				ins:opcode(0xB0 + dst.i)
				ins:imm8(check_imm8(src))
				ins:encode()
				return
			end

			if dst.bits == 64 then ins:wide_mode() end

			ins:opcode(0xB8 + dst.i)
			ins:encode()

			if dst.bits == 64 then
				if signed then self:emit_i64(src) else self:emit_u64(src) end
			else
				if signed then self:emit_i32(src) else self:emit_u32(src) end
			end

			return
		end

		if src:pure_displacement() and type(src.disp) == "cdata" then
			if dst.reg == "rax" and operand_size(src) == 64 then
				-- Load from 64-bit absolute address to rax (moffs encoding)
				ins:wide_mode()
				ins:opcode(0xA1)
				ins:displace(src.disp)
				ins:encode()
				return
			elseif dst.bits == 64 then
				-- Load from 64-bit absolute address by loading the address into dst first
				local size = src.size
				self:mov(dst, src.disp)
				src = dst:memory_address()
				src.size = size
			else
				src = absolute_to_r11(self, src, dst)
			end
		end

		if dst:pure_displacement() and type(dst.disp) == "cdata" then
			if src.reg == "rax" and operand_size(dst) == 64 then
				-- Store rax to 64-bit absolute address (moffs encoding)
				ins:wide_mode()
				ins:opcode(0xA3)
				ins:displace(dst.disp)
				ins:encode()
				return
			end

			-- Store to 64-bit absolute address through a temporary register
			if src.reg == "r11" then
				error("cannot store r11 to a 64-bit absolute address, r11 is used as a temporary", 2)
			end

			local mem = R.r11:memory_address()
			mem.size = dst.size
			self:push(R.r11)
			self:mov(R.r11, dst.disp)
			ins:setup_operands(src, mem)
			ins:opcode(ins.size == 8 and 0x88 or 0x89)
			ins:encode()
			self:pop(R.r11)
			return
		end

		if src:is_indirect() then
			-- Memory to register
			ins:setup_operands(dst, src)
			ins:opcode(ins.size == 8 and 0x8A or 0x8B)
		elseif dst.reg or dst:is_indirect() then
			-- Register to register or memory
			ins:setup_operands(src, dst)
			ins:opcode(ins.size == 8 and 0x88 or 0x89)
		else
			error(
				"mov " .. tostring(dst) .. ", " .. tostring(src) .. " is not a valid combination",
				2
			)
		end

		ins:encode()
	end

	do -- basic functions
		function Assembler:ret()
			self:opcode(0xC3)
		end

		function Assembler:nop()
			self:opcode(0x90)
		end

		function Assembler:int3()
			self:opcode(0xCC)
		end

		local function check_stack_operand(name, reg)
			if reg:is_indirect() or reg.class or reg.bits ~= 64 then
				error(name .. " " .. tostring(reg) .. " is not valid, only 64-bit registers can be used", 3)
			end
		end

		function Assembler:push(reg)
			local ins = self:ins()

			if is_imm(reg) then
				ins:opcode(0x68)
				ins:imm32(check_imm32(reg))
				ins:encode()
				return
			end

			check_stack_operand("push", reg)

			if reg.is_extended then ins:extend_opcode_reg() end

			ins:opcode(0x50 + reg.i)
			ins:encode()
		end

		function Assembler:pop(reg)
			local ins = self:ins()
			check_stack_operand("pop", reg)

			if reg.is_extended then ins:extend_opcode_reg() end

			ins:opcode(0x58 + reg.i)
			ins:encode()
		end

		function Assembler:syscall()
			self:opcode(0x0F, 0x05)
		end

		do
			-- r_rm and rm_r are the 16/32/64-bit opcodes, the 8-bit opcodes are one less
			local function dst_src_instruction(r_rm, rm_r, opcode_ext)
				return function(self, dst, src)
					dst = absolute_to_r11(self, dst, src)
					src = absolute_to_r11(self, src, dst)
					local ins = self:ins()

					if is_imm(src) then
						local size = operand_size(dst)

						if size == 8 then
							src = check_imm8(src)

							if is_accumulator(dst) then
								-- short form: op al, imm8
								ins:opcode(opcode_ext * 8 + 4)
								ins:imm8(src)
								ins:encode()
								return
							end

							ins:opcode(0x80)
							ins:imm8(src)
						else
							src = check_imm32(src)

							if src >= -128 and src <= 127 then
								ins:opcode(0x83)
								ins:imm8(src)
							elseif is_accumulator(dst) then
								-- short form: op eax/rax, imm32
								if size == 64 then ins:wide_mode() end

								ins:opcode(opcode_ext * 8 + 5)
								ins:imm32(src)
								ins:encode()
								return
							else
								ins:opcode(0x81)
								ins:imm32(src)
							end
						end

						ins:setup_operands(opcode_ext, dst)
					elseif src:is_indirect() then
						-- reg ← r/m
						ins:setup_operands(dst, src)
						ins:opcode(ins.size == 8 and r_rm - 1 or r_rm)
					else
						-- r/m ← reg
						ins:setup_operands(src, dst)
						ins:opcode(ins.size == 8 and rm_r - 1 or rm_r)
					end

					ins:encode()
				end
			end

			Assembler.add = dst_src_instruction(0x03, 0x01, 0)
			Assembler.or_ = dst_src_instruction(0x0B, 0x09, 1)
			Assembler.adc = dst_src_instruction(0x13, 0x11, 2)
			Assembler.sbb = dst_src_instruction(0x1B, 0x19, 3)
			Assembler.and_ = dst_src_instruction(0x23, 0x21, 4)
			Assembler.sub = dst_src_instruction(0x2B, 0x29, 5)
			Assembler.xor = dst_src_instruction(0x33, 0x31, 6)
			Assembler.cmp = dst_src_instruction(0x3B, 0x39, 7)
		end

		do
			-- opcode is the 16/32/64-bit opcode, the 8-bit opcode is one less
			local function instruction(opcode, ext)
				return function(self, dst)
					dst = absolute_to_r11(self, dst)
					local ins = self:ins()
					ins:setup_operands(ext, dst)
					ins:opcode(ins.size == 8 and opcode - 1 or opcode)
					ins:encode()
				end
			end

			Assembler.inc = instruction(0xFF, 0)
			Assembler.dec = instruction(0xFF, 1)
			Assembler.not_ = instruction(0xF7, 2)
			Assembler.neg = instruction(0xF7, 3)
			-- these operate on rdx:rax
			Assembler.mul = instruction(0xF7, 4)
			Assembler.imul = instruction(0xF7, 5)
			Assembler.div = instruction(0xF7, 6)
			Assembler.idiv = instruction(0xF7, 7)
		end

		do
			-- count is an immediate or cl
			local function shift_instruction(ext)
				return function(self, dst, count)
					dst = absolute_to_r11(self, dst)
					local ins = self:ins()
					local opcode
					local imm

					if type(count) == "table" then
						if count.reg ~= "cl" then error("shift count must be an immediate or cl", 2) end

						opcode = 0xD3
					elseif is_imm(count) then
						count = tonumber(count)
						assert(count >= 0 and count <= 63, "shift count must be between 0 and 63")

						if count == 1 then
							opcode = 0xD1
						else
							opcode = 0xC1
							imm = count
						end
					else
						error("shift count must be an immediate or cl", 2)
					end

					ins:setup_operands(ext, dst)
					ins:opcode(ins.size == 8 and opcode - 1 or opcode)

					if imm then ins:imm8(imm) end

					ins:encode()
				end
			end

			Assembler.rol = shift_instruction(0)
			Assembler.ror = shift_instruction(1)
			Assembler.shl = shift_instruction(4)
			Assembler.sal = Assembler.shl
			Assembler.shr = shift_instruction(5)
			Assembler.sar = shift_instruction(7)
		end
	end

	do -- zero and sign extension
		local function source_size(name, src)
			local size = operand_size(src)

			if src:is_indirect() and not src.size then
				error(name .. " needs a sized memory operand, use byte(), word() or dword()", 3)
			end

			return size
		end

		local function extend(self, name, dst, src, opcodes)
			src = absolute_to_r11(self, src, dst)
			local size = source_size(name, src)

			if dst:is_indirect() or (dst.bits ~= 32 and dst.bits ~= 64) or not opcodes[size] or size >= dst.bits then
				error(name .. " " .. tostring(dst) .. ", " .. tostring(src) .. " is not a valid combination", 3)
			end

			local ins = self:ins()
			ins.mixed_size = true
			ins:opcode(unpack(opcodes[size]))
			ins:setup_operands(dst, src)
			ins:encode()
		end

		-- movzx r32/r64, r8/m8/m16 (zero extending a 32-bit value is just mov r32, r/m32)
		function Assembler:movzx(dst, src)
			extend(self, "movzx", dst, src, {[8] = {0x0F, 0xB6}, [16] = {0x0F, 0xB7}})
		end

		-- movsx r32/r64, r8/m8/m16 and r64, r32/m32
		function Assembler:movsx(dst, src)
			extend(self, "movsx", dst, src, {[8] = {0x0F, 0xBE}, [16] = {0x0F, 0xBF}, [32] = {0x63}})
		end

		Assembler.movsxd = Assembler.movsx
	end

	function Assembler:lea(dst, src)
		if not src:is_indirect() then
			error("LEA requires indirect source operand")
		end

		if dst.bits ~= 32 and dst.bits ~= 64 then
			error("LEA requires a 32 or 64-bit destination register", 2)
		end

		local ins = self:ins()
		-- the size of the memory operand does not matter for lea
		ins.mixed_size = true
		ins:opcode(0x8D)
		ins:setup_operands(dst, src)
		ins:encode()
	end

	do -- sse
		local function is_xmm(op)
			return type(op) == "table" and op.class == "simd" and not op:is_indirect()
		end

		local function is_gpr(op)
			return type(op) == "table" and not op.class and not op:is_indirect() and (op.bits == 32 or op.bits == 64)
		end

		local function expect(ok, name, dst, src)
			if not ok then
				error(name .. " " .. tostring(dst) .. ", " .. tostring(src) .. " is not a valid combination", 3)
			end
		end

		-- prefix selects the variant: nil = ps, operand_size_override = pd, repe = ss, repne = sd
		local function emit(self, prefix, opcode, reg, rm)
			local ins = self:ins()

			if prefix then ins:prefix(prefix) end

			ins.allow_simd = true
			ins:opcode(0x0F, opcode)
			ins:setup_operands(reg, rm)
			return ins
		end

		-- xmm, xmm/mem
		local function arithmetic(name, prefix, opcode)
			Assembler[name] = function(self, dst, src)
				src = absolute_to_r11(self, src, dst)
				expect(is_xmm(dst) and (is_xmm(src) or src:is_indirect()), name, dst, src)
				emit(self, prefix, opcode, dst, src):encode()
			end
		end

		for suffix, prefix in pairs({ps = false, pd = "operand_size_override", ss = "repe", sd = "repne"}) do
			arithmetic("add" .. suffix, prefix, 0x58)
			arithmetic("mul" .. suffix, prefix, 0x59)
			arithmetic("sub" .. suffix, prefix, 0x5C)
			arithmetic("min" .. suffix, prefix, 0x5D)
			arithmetic("div" .. suffix, prefix, 0x5E)
			arithmetic("max" .. suffix, prefix, 0x5F)
			arithmetic("sqrt" .. suffix, prefix, 0x51)
		end

		for suffix, prefix in pairs({ps = false, pd = "operand_size_override"}) do
			arithmetic("and" .. suffix, prefix, 0x54)
			arithmetic("andn" .. suffix, prefix, 0x55)
			arithmetic("or" .. suffix, prefix, 0x56)
			arithmetic("xor" .. suffix, prefix, 0x57)
			arithmetic("unpckl" .. suffix, prefix, 0x14)
			arithmetic("unpckh" .. suffix, prefix, 0x15)
		end

		arithmetic("ucomiss", false, 0x2E)
		arithmetic("ucomisd", "operand_size_override", 0x2E)
		arithmetic("comiss", false, 0x2F)
		arithmetic("comisd", "operand_size_override", 0x2F)
		arithmetic("cvtss2sd", "repe", 0x5A)
		arithmetic("cvtsd2ss", "repne", 0x5A)
		arithmetic("cvtps2pd", false, 0x5A)
		arithmetic("cvtpd2ps", "operand_size_override", 0x5A)

		-- xmm, xmm/mem or mem, xmm
		local function move(name, prefix, load, store)
			Assembler[name] = function(self, dst, src)
				dst = absolute_to_r11(self, dst, src)
				src = absolute_to_r11(self, src, dst)

				if is_xmm(dst) and (is_xmm(src) or src:is_indirect()) then
					emit(self, prefix, load, dst, src):encode()
				elseif dst:is_indirect() and is_xmm(src) then
					emit(self, prefix, store, src, dst):encode()
				else
					expect(false, name, dst, src)
				end
			end
		end

		move("movss", "repe", 0x10, 0x11)
		move("movsd", "repne", 0x10, 0x11)
		move("movups", false, 0x10, 0x11)
		move("movupd", "operand_size_override", 0x10, 0x11)
		move("movaps", false, 0x28, 0x29)
		move("movapd", "operand_size_override", 0x28, 0x29)
		move("movdqu", "repe", 0x6F, 0x7F)
		move("movdqa", "operand_size_override", 0x6F, 0x7F)

		-- xmm, gpr/mem (cvtsi2sd xmm, [mem] converts a 32-bit integer)
		local function from_int(name, prefix)
			Assembler[name] = function(self, dst, src)
				src = absolute_to_r11(self, src, dst)
				expect(is_xmm(dst) and (is_gpr(src) or src:is_indirect()), name, dst, src)
				local ins = emit(self, prefix, 0x2A, dst, src)

				if (is_gpr(src) and src.bits == 64) or (src:is_indirect() and src.size == 64) then
					ins:wide_mode()
				end

				ins:encode()
			end
		end

		from_int("cvtsi2ss", "repe")
		from_int("cvtsi2sd", "repne")

		-- gpr, xmm/mem
		local function to_int(name, prefix, opcode)
			Assembler[name] = function(self, dst, src)
				src = absolute_to_r11(self, src, dst)
				expect(is_gpr(dst) and (is_xmm(src) or src:is_indirect()), name, dst, src)
				emit(self, prefix, opcode, dst, src):encode()
			end
		end

		to_int("cvttss2si", "repe", 0x2C)
		to_int("cvttsd2si", "repne", 0x2C)
		to_int("cvtss2si", "repe", 0x2D)
		to_int("cvtsd2si", "repne", 0x2D)

		-- moves between general purpose and xmm registers, wide selects movq over movd
		local function movd(name, wide)
			Assembler[name] = function(self, dst, src)
				dst = absolute_to_r11(self, dst, src)
				src = absolute_to_r11(self, src, dst)
				local ins

				if is_xmm(dst) and (is_gpr(src) or (src:is_indirect() and not wide)) then
					ins = emit(self, "operand_size_override", 0x6E, dst, src)
				elseif (is_gpr(dst) or (dst:is_indirect() and not wide)) and is_xmm(src) then
					ins = emit(self, "operand_size_override", 0x7E, src, dst)
				elseif wide and is_xmm(dst) and (is_xmm(src) or src:is_indirect()) then
					ins = emit(self, "repe", 0x7E, dst, src)
				elseif wide and dst:is_indirect() and is_xmm(src) then
					ins = emit(self, "operand_size_override", 0xD6, src, dst)
				else
					expect(false, name, dst, src)
				end

				if wide and (is_gpr(dst) or is_gpr(src)) then ins:wide_mode() end

				ins:encode()
			end
		end

		movd("movd", false)
		movd("movq", true)
	end

	-- condition codes and their aliases, used by jcc, setcc and cmovcc
	local condition_codes = {
		o = 0,
		no = 1,
		b = 2, c = 2, nae = 2,
		ae = 3, nb = 3, nc = 3,
		e = 4, z = 4,
		ne = 5, nz = 5,
		be = 6, na = 6,
		a = 7, nbe = 7,
		s = 8,
		ns = 9,
		p = 10, pe = 10,
		np = 11, po = 11,
		l = 12, nge = 12,
		ge = 13, nl = 13,
		le = 14, ng = 14,
		g = 15, nle = 15,
	}

	do -- conditional moves and sets
		for name, cc in pairs(condition_codes) do
			-- setcc r8/m8, sets the byte to 1 if the condition holds, otherwise 0
			Assembler["set" .. name] = function(self, dst)
				dst = absolute_to_r11(self, dst)

				if dst:is_indirect() and not dst.size then dst = dst:byte() end

				if operand_size(dst) ~= 8 then
					error("set" .. name .. " " .. tostring(dst) .. " is not valid, the destination must be a byte", 2)
				end

				local ins = self:ins()
				ins:opcode(0x0F, 0x90 + cc)
				ins:setup_operands(0, dst)
				ins:encode()
			end

			-- cmovcc r32/r64, r/m32/r/m64
			Assembler["cmov" .. name] = function(self, dst, src)
				src = absolute_to_r11(self, src, dst)

				if dst:is_indirect() or (dst.bits ~= 32 and dst.bits ~= 64) then
					error("cmov" .. name .. " needs a 32 or 64-bit destination register", 2)
				end

				local ins = self:ins()
				ins:opcode(0x0F, 0x40 + cc)
				ins:setup_operands(dst, src)
				ins:encode()
			end
		end
	end

	do -- jump labels
		local function jump_function(...)
			local opcodes = {...}
			return function(self, label)
				local jump_pos = self.pos

				if self.labels[label] and self.labels[label].defined then
					local target_pos = self.labels[label].pos
					local rel32 = target_pos - (jump_pos + 4 + #opcodes)
					self:opcode(unpack(opcodes))
					self:emit_i32(rel32)
				else
					if not self.labels[label] then
						self.labels[label] = {references = {}, defined = false}
					end

					table.insert(
						self.labels[label].references,
						{
							pos = jump_pos,
							type = #opcodes == 1 and "near" or "long_conditional",
							size = 4 + #opcodes,
						}
					)
					self:opcode(unpack(opcodes))
					self:emit(0, 0, 0, 0)
				end
			end
		end

		-- target is a label name, a register or memory operand, or (for call) an absolute address
		local function branch_function(label_func, opcode_ext)
			return function(self, target)
				if type(target) == "string" then return label_func(self, target) end

				if is_imm(target) then
					if opcode_ext ~= 2 then
						error("jmp to an absolute address is not supported, load it into a register first", 2)
					end

					-- r11 is caller saved and not used for arguments
					self:mov(R.r11, target)
					target = R.r11
				end

				if not target:is_indirect() and target.bits ~= 64 then
					error("only 64-bit registers can be used as a branch target", 2)
				end

				local ins = self:ins()
				ins.default64 = true
				ins:opcode(0xFF)
				ins:setup_operands(opcode_ext, target)
				ins:encode()
			end
		end

		for name, cc in pairs(condition_codes) do
			Assembler["j" .. name] = jump_function(0x0F, 0x80 + cc)
		end

		Assembler.jmp = branch_function(jump_function(0xE9), 4)
		Assembler.call = branch_function(jump_function(0xE8), 2)
		local map = {
			["=="] = Assembler.je,
			["~="] = Assembler.jne,
			["<"] = Assembler.jl,
			["<="] = Assembler.jle,
			[">"] = Assembler.jg,
			[">="] = Assembler.jge,
		}

		function Assembler:jump(label, cond)
			if not cond then self:jmp(label) else map[cond](self, label) end
		end

		function Assembler:label(name)
			if self.labels[name] and self.labels[name].defined then
				error(string.format("Label '%s' already defined", name))
			end

			if not self.labels[name] then
				self.labels[name] = {references = {}, defined = false}
			end

			self.labels[name].pos = self.pos
			self.labels[name].defined = true
		end

		function Assembler:resolve_labels(code)
			local bytes = {string.byte(code, 1, #code)}

			for name, label in pairs(self.labels or {}) do
				if not label.defined then error("Undefined label: " .. name) end

				for _, ref in ipairs(label.references) do
					local next_instruction_pos = ref.pos + ref.size
					local offset = label.pos - next_instruction_pos
					assert(offset > -2 ^ 31 and offset < 2 ^ 31)
					local offset_pos = ref.pos + (ref.type == "near" and 1 or 2)
					bytes[offset_pos] = bit.band(offset, 0xFF)
					bytes[offset_pos + 1] = bit.band(bit.rshift(offset, 8), 0xFF)
					bytes[offset_pos + 2] = bit.band(bit.rshift(offset, 16), 0xFF)
					bytes[offset_pos + 3] = bit.band(bit.rshift(offset, 24), 0xFF)
				end
			end

			return string.char(unpack(bytes))
		end
	end

	require("moondust.breakpoint")(Assembler) -- debug
end
