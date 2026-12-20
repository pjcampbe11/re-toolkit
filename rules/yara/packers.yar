/*
  packers.yar - packed binaries.

  A packed binary hides its strings and code until it runs. match_source.py, YARA
  string rules and static decompilation all come up empty on it. Unpack first, or
  work from a memory dump of the running process.
*/

rule Packer_UPX
{
    meta:
        mitre_attack = "T1027.002"
        description = "UPX-packed ELF or PE. Strings and decompilation will be useless until unpacked (upx -d)"
    strings:
        $magic = "UPX!" ascii
        $s0 = "UPX0" ascii
        $s1 = "UPX1" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d) and $magic and ($s0 or $s1)
}
