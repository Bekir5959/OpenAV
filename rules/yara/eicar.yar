// SPDX-License-Identifier: AGPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 Bekir <195922150+Bekir5959@users.noreply.github.com>
// EICAR anti-malware test file detection.
//
// The 68-byte EICAR string is written as hex so that this rule file itself is not detected
// by other scanners and the repository never contains the literal string (CLAUDE.md §5).
//
// Required meta for every rule in this repository (checked by `av-cli rules check`):
//   id          stable rule identifier (also used as the signal id)
//   verdict     "malicious" | "suspicious" | "info"
//   confidence  0..100 (malicious + confidence >= 90 is decisive)
//   score       0..1000 points added to the risk score
//   attack      comma-separated MITRE ATT&CK technique IDs (may be empty)
//   description human-readable reason

rule EICAR_TEST_FILE
{
    meta:
        id = "EICAR_TEST_FILE"
        verdict = "malicious"
        confidence = 100
        score = 100
        attack = ""
        description = "EICAR anti-malware test file (strict definition: at offset 0, file <= 128 bytes, only whitespace after it)"

    strings:
        $eicar = {
            58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34
            28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D
            53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55
            53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A
        }

    condition:
        $eicar at 0 and filesize <= 128 and
        (filesize == 68 or
         for all i in (68..filesize - 1) : (
             uint8(i) == 0x20 or uint8(i) == 0x09 or uint8(i) == 0x0A or
             uint8(i) == 0x0D or uint8(i) == 0x1A))
}

rule EICAR_EMBEDDED
{
    meta:
        id = "EICAR_EMBEDDED"
        verdict = "suspicious"
        confidence = 60
        score = 40
        attack = ""
        description = "EICAR test string embedded inside a larger file (not the strict test file; a data container is not condemned for planted bytes, THREAT_MODEL T-12)"

    strings:
        $eicar = {
            58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34
            28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D
            53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55
            53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A
        }

    condition:
        $eicar and not EICAR_TEST_FILE
}
