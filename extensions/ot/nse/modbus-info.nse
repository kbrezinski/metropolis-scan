local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"

description = [[
Identifies a Modbus/TCP device with one "Read Device Identification" request
(function 43/14, basic objects) on one connection. No coil or register is read
or written.

Stock modbus-discover opens a new connection for each unit ID, up to 246, until
one answers. This check asks only the unit ID given.
]]

---
-- @usage nmap -sT -Pn -p 502 --script modbus-info <host>
-- @args modbus-info.unit Unit ID, 0-255 (default 1).
-- @output
-- 502/tcp open  mbap
-- | modbus-info:
-- |   Unit: 1
-- |   Vendor: Example
-- |   Product code: EX-1
-- |_  Revision: 1.0

author = "Metropolis Scan"
license = "GNU AGPLv3"
categories = {"discovery", "safe"}

portrule = shortport.port_or_service(502, {"mbap", "modbus"}, "tcp")

local NAMES = { [0] = "Vendor", [1] = "Product code", [2] = "Revision" }

action = function(host, port)
  local unit = math.tointeger(tonumber(stdnse.get_script_args(SCRIPT_NAME .. ".unit") or 1))
  if not unit or unit < 0 or unit > 255 then return "ERROR: unit must be 0-255" end
  local socket = nmap.new_socket()
  socket:set_timeout(5000)
  if not socket:connect(host, port) then return nil end
  socket:send(string.pack(">I2I2I2BBBBB", 1, 0, 5, unit, 0x2B, 0x0E, 1, 0))
  local ok, data = socket:receive_buf(function(buffer)
    if #buffer < 6 then return nil end
    local size = 6 + string.unpack(">I2", buffer, 5)
    if string.unpack(">I2", buffer, 3) ~= 0 or size > 260 then return #buffer, #buffer end
    if #buffer >= size then return size, size end
  end, true)
  socket:close()
  if not ok then return ("No reply for unit %d. Inconclusive: the unit ID may differ"):format(unit) end
  if #data < 9 or string.unpack(">I2I2", data) ~= 1 or string.unpack(">I2", data, 3) ~= 0 then
    return "Service replied, but not with a valid Modbus message"
  end

  port.version.name = "modbus"
  local out = stdnse.output_table()
  out["Unit"] = data:byte(7)
  local code = data:byte(8)
  if code == 0xAB then
    out["Device identification"] = ("not provided (Modbus exception %d)"):format(data:byte(9))
  elseif code == 0x2B and #data >= 14 then
    local at = 15
    for _ = 1, data:byte(14) do
      local id, size = data:byte(at, at + 1)
      if not size or at + 1 + size > #data then break end
      out[NAMES[id] or ("Object " .. id)] = data:sub(at + 2, at + 1 + size)
      at = at + 2 + size
    end
  else
    return "Service replied, but not with a valid Modbus message"
  end
  nmap.set_port_version(host, port)
  return out
end
