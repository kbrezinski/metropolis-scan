local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local string = require "string"
local table = require "table"

description = [[
Identifies a DNP3 (IEEE 1815) outstation with the data link layer's
"Request Link Status" frame. No application-layer request is sent: nothing is
read, written, controlled, restarted or time-synchronized.

Addresses are tried one at a time on a single connection and the script stops
at the first valid reply. An outstation normally answers only its own address,
and may ignore a master address it does not know, so silence is inconclusive.
Some outstations accept one master connection; connecting may displace it.
]]

---
-- @usage nmap -sT -Pn -p 20000 --script dnp3-info <host>
-- @usage nmap -sT -Pn -p 20000 --script dnp3-info --script-args 'dnp3-info.addresses={10,11},dnp3-info.master=1' <host>
-- @args dnp3-info.addresses Outstation address, or several in braces (default 1,2,3,4,10). Each 0-65519.
-- @args dnp3-info.master Source (master) address to use (default 1).
-- @args dnp3-info.delay Pause between addresses (default 1s).
-- @output
-- 20000/tcp open  dnp
-- | dnp3-info:
-- |   Outstation address: 10
-- |   Reply: Link Status
-- |_  Secure Authentication: not tested

author = "Metropolis Scan"
license = "GNU AGPLv3"
categories = {"discovery"}

portrule = shortport.port_or_service(20000, {"dnp", "dnp3"}, "tcp")

local REPLIES = { [0] = "ACK", [1] = "NACK", [11] = "Link Status", [15] = "Link service not supported" }

local function crc(data)
  local c = 0
  for i = 1, #data do
    c = c ~ data:byte(i)
    for _ = 1, 8 do
      if c & 1 == 1 then c = (c >> 1) ~ 0xA6BC else c = c >> 1 end
    end
  end
  return ~c & 0xFFFF
end

-- Control 0xC9: from master, primary, function 9 (Request Link Status).
local function link_status_request(outstation, master)
  local header = string.pack("<BBBBI2I2", 0x05, 0x64, 5, 0xC9, outstation, master)
  return header .. string.pack("<I2", crc(header))
end

-- Returns function code, source, destination for the first valid header.
local function parse(data)
  local at = data:find("\x05\x64", 1, true)
  while at and #data >= at + 9 do
    local header = data:sub(at, at + 7)
    if string.unpack("<I2", data, at + 8) == crc(header) then
      local control, dest, source = string.unpack("<BI2I2", header, 4)
      return control, source, dest
    end
    at = data:find("\x05\x64", at + 1, true)
  end
end

action = function(host, port)
  local master = tonumber(stdnse.get_script_args(SCRIPT_NAME .. ".master") or 1)
  local delay = stdnse.parse_timespec(stdnse.get_script_args(SCRIPT_NAME .. ".delay") or "1s")
  local wanted = stdnse.get_script_args(SCRIPT_NAME .. ".addresses") or "1,2,3,4,10"
  if type(wanted) == "table" then wanted = table.concat(wanted, ",") end
  local addresses = {}
  for item in tostring(wanted):gmatch("[^,%s]+") do
    local n = math.tointeger(tonumber(item))
    if not n or n < 0 or n > 65519 then return "ERROR: addresses must be 0-65519" end
    addresses[#addresses + 1] = n
  end
  master = math.tointeger(master)
  if not master or master < 0 or master > 65519 or not delay then return "ERROR: invalid master address or delay" end

  local socket = nmap.new_socket()
  socket:set_timeout(3000)
  if not socket:connect(host, port) then return nil end
  local tried = {}
  for i, address in ipairs(addresses) do
    if i > 1 then stdnse.sleep(delay) end
    if not socket:send(link_status_request(address, master)) then break end
    tried[#tried + 1] = address
    local ok, data = socket:receive_bytes(10)
    if ok then
      local control, source = parse(data)
      if control and control & 0x40 == 0 then
        socket:close()
        port.version.name = "dnp3"
        nmap.set_port_version(host, port)
        local code = control & 0x0F
        local out = stdnse.output_table()
        out["Outstation address"] = source
        out["Reply"] = REPLIES[code] or ("function " .. code)
        out["Secure Authentication"] = "not tested"
        return out
      elseif not control then
        socket:close()
        return "Service replied, but not with a valid DNP3 frame"
      end
    elseif data ~= "TIMEOUT" then
      break
    end
  end
  socket:close()
  if #tried > 0 then
    return "No DNP3 reply for addresses " .. table.concat(tried, ",") .. ". Inconclusive: address or master may differ"
  end
end
