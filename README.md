# Analysis of memory dump using `volatility`

```sh
$ python /opt/volatility/vol.py -f memory.raw windows.info.Info
Volatility 3 Framework 2.26.0
Progress:  100.00		PDB scanning finished                                                                                              
Variable	Value

Kernel Base	0xf80437a00000
DTB	0x1ad000
Symbols	file:///opt/volatility/volatility3/symbols/windows/ntkrnlmp.pdb/CA8E2F01B822EDE6357898BFBF862997-1.json.xz
Is64Bit	True
IsPAE	False
layer_name	0 WindowsIntel32e
memory_layer	1 FileLayer
KdVersionBlock	0xf8043860f368
Major/Minor	15.19041
MachineType	34404
KeNumberProcessors	4
SystemTime	2024-09-05 16:01:34+00:00
NtSystemRoot	C:\Windows
NtProductType	NtProductWinNt
NtMajorVersion	10
NtMinorVersion	0
PE MajorOperatingSystemVersion	10
PE MinorOperatingSystemVersion	0
PE Machine	34404
PE TimeDateStamp	Wed Jan  4 04:27:11 1995
```

[Processes](pslist)

[Files](filescan)

[Processus tree](pstree)

Using the results of [pstree](pstree), we found that `mmc.exe` comes from Microsoft Edge downloads:

```
*** 3120	3144	mmc.exe	0xa78511394080	14	-	1	False	2024-09-05 15:58:11.000000 UTC	N/A	\Device\HarddiskVolume3\Windows\System32\mmc.exe	"C:\Windows\system32\mmc.exe" "C:\Users\IEUser\AppData\Local\Temp\MicrosoftEdgeDownloads\91617dd3-f62f-4c28-ba7d-8769251040b3\family_image.msc" 	C:\Windows\system32\mmc.exe
```

The hypothesis that this is the suspicious file is confirmed my the results of the [malfind](malfind) plugin that identified `mmc.exe` as malicious. By inspecting the other processes from [pslist](pslist), we see that `mcc.exe` with PID `3120` started the process `dllhost.dll` (PID `7736`). Actually, `mmc.exe` is legitimate (Microsoft Management Consol), but was used to start `C:\Users\IEUser\AppData\Local\Temp\MicrosoftEdgeDownloads\91617dd3-f62f-4c28-ba7d-8769251040b3\family_image.msc`

So we can search for a compressed file `.zip`, `.tar`, `.7z`, in [filescan](filescan) but we only found `\Assets\Archive.zip`, which doesn't seem to be the malware due to its location. However, we can search in the raw memory using a hex editor (I used [HexEdIt](https://hexed.it/)) for `"family_image"`. There we find the filename `family_image.zip` many times. Let's inspect some of them to try to see where they do come from. 

```
┌────────┬─────────────────────────┬─────────────────────────┬────────┬────────┐
│13986160│ 6a 75 6d 70 28 27 63 6c ┊ 6f 75 64 5f 73 61 76 65 │jump('cl┊oud_save│
│13986170│ 5f 61 74 74 61 63 68 6d ┊ 65 6e 74 5f 64 69 61 6c │_attachm┊ent_dial│
│13986180│ 6f 67 27 2c 20 7b 22 63 ┊ 61 6c 6c 62 61 63 6b 5f │og', {"c┊allback_│
│13986190│ 75 73 65 63 61 73 65 22 ┊ 3a 22 61 74 74 61 63 68 │usecase"┊:"attach│
│139861a0│ 6d 65 6e 74 5f 73 61 76 ┊ 65 64 5f 74 6f 5f 63 6c │ment_sav┊ed_to_cl│
│139861b0│ 6f 75 64 22 2c 22 63 6f ┊ 6e 66 69 67 75 72 61 74 │oud","co┊nfigurat│
│139861c0│ 69 6f 6e 22 3a 7b 22 66 ┊ 69 6c 65 73 22 3a 5b 7b │ion":{"f┊iles":[{│
│139861d0│ 22 6e 61 6d 65 22 3a 22 ┊ 66 61 6d 69 6c 79 5f 69 │"name":"┊family_i│
│139861e0│ 6d 61 67 65 2e 7a 69 70 ┊ 22 2c 22 73 69 7a 65 22 │mage.zip┊","size"│
│139861f0│ 3a 31 39 37 31 35 31 37 ┊ 2c 22 73 6f 75 72 63 65 │:1971517┊,"source│
│13986200│ 55 72 6c 22 3a 22 68 74 ┊ 74 70 73 3a 2f 2f 74 75 │Url":"ht┊tps://tu│
│13986210│ 72 73 2d 75 73 2e 75 69 ┊ 2d 70 6f 72 74 61 6c 2e │rs-us.ui┊-portal.│
│13986220│ 63 6f 6d 2f 74 6f 6b 65 ┊ 6e 2f 41 74 5f 46 61 67 │com/toke┊n/At_Fag│
│13986230│ 6c 6b 6f 79 54 5a 33 48 ┊ 4c 66 72 75 33 74 22 7d │lkoyTZ3H┊Lfru3t"}│
│13986240│ 5d 7d 7d 29 3b 7d 2c 66 ┊ 75 6e 63 74 69 6f 6e 28 │]}});},f┊unction(│
│13986250│ 61 74 74 72 73 29 7b 70 ┊ 68 78 2e 73 74 61 74 69 │attrs){p┊hx.stati│
└────────┴─────────────────────────┴─────────────────────────┴────────┴────────┘
```

We found that the dump contains the request made to download the malware. The source is `https://turs-us.ui-portal.com/token/At_FaglkoyTZ3HLfru3t`. We know that the user deleted the files he's downloaded, and cant find the zip archive in [filescan](filescan). A way to try to see if we can get the file back in the memory dump is to search for magic numbers. Let's build a sample zip archive:
`$ 7z a -tzip test.zip test`

For an archive that contains only one file, the structure of the *local file header* is as follows:

```
Bytes | Description
------+-------------------------------------------------------------------
    4 | Signature
    2 | Minimum version needed to extract
    2 | Bit flag
    2 | Compression method
    2 | File last modification time (MS-DOS format)
    2 | File last modification date (MS-DOS format)
    4 | CRC-32 of uncompressed data
    4 | Compressed size
    4 | Uncompressed size
    2 | File name length (n)
    2 | Extra field length (m)
    n | File name
    m | Extra field 
```

The one of a *central diretory file header* is:

```
Bytes | Description
------+-------------------------------------------------------------------
    4 | Signature (0x02014b50)
    2 | Version made by
    2 | Minimum version needed to extract
    2 | Bit flag
    2 | Compression method
    2 | File last modification time (MS-DOS format)
    2 | File last modification date (MS-DOS format)
    4 | CRC-32 of uncompressed data
    4 | Compressed size
    4 | Uncompressed size
    2 | File name length (n)
    2 | Extra field length (m)
    2 | File comment length (k)
    2 | Disk number where file starts
    2 | Internal file attributes
    4 | External file attributes
    4 | Offset of local file header (from start of disk)
    n | File name
    m | Extra field
    k | File comment 
```

(Source: [Medium](https://medium.com/@felixstridsberg/the-zip-file-format-6c8a160d1c34))

This page also explains well the structure of PKZip (zip) files: [](https://users.cs.jmu.edu/buchhofp/forensics/formats/pkzip.html).

The signature is composed of 2 fixed bytes (`PK`), followed by a type signature:

- `0x0304`: local file headers
- `0x0102`: central directory file header
- `0x0506`: en of central directory record

```
+---------------------------+
| Local File Header(s)     |
| File Data                |
| (Repeat for each file)   |
+---------------------------+
| Central Directory Header |
| (One per file)           |
+---------------------------+
| End of Central Directory |
+---------------------------+
```


In our test, we can verify this:

```
┌────────┬─────────────────────────┬─────────────────────────┬────────┬────────┐
│00000000│ 50 4b 03 04 0a 03 00 00 ┊ 00 00 c3 ad 03 5b 0c 7e │PK••_•00┊00××•[_~│
│00000010│ 7f d8 04 00 00 00 04 00 ┊ 00 00 04 00 00 00 74 65 │•×•000•0┊00•000te│
│00000020│ 73 74 74 65 73 74 50 4b ┊ 01 02 3f 03 0a 03 00 00 │sttestPK┊••?•_•00│
│00000030│ 00 00 c3 ad 03 5b 0c 7e ┊ 7f d8 04 00 00 00 04 00 │00××•[_~┊•×•000•0│
│00000040│ 00 00 04 00 24 00 00 00 ┊ 00 00 00 00 20 80 a4 81 │00•0$000┊0000 ×××│
│00000050│ 00 00 00 00 74 65 73 74 ┊ 0a 00 20 00 00 00 00 00 │0000test┊_0 00000│
│00000060│ 01 00 18 00 80 fc c5 3f ┊ af 04 dc 01 80 fc c5 3f │•0•0×××?┊×•×•×××?│
│00000070│ af 04 dc 01 80 fc c5 3f ┊ af 04 dc 01 50 4b 05 06 │×•×•×××?┊×•×•PK••│
│00000080│ 00 00 00 00 01 00 01 00 ┊ 56 00 00 00 26 00 00 00 │0000•0•0┊V000&000│
│00000090│ 00 00                   ┊                         │00      ┊        │
└────────┴─────────────────────────┴─────────────────────────┴────────┴────────┘
```

We found here a *local file entry* of the file named `test`, followed by one *central directory file header*, and finally the end of central directory. if there are many files in the archive, we'll see one *local file entry* for each file, as well as on *central directory file header* for each file as well. 

We can search in the dump for these magic number. After long minutes increasing my myopia, I found this interesting section:

```
┌────────┬─────────────────────────┬─────────────────────────┬────────┬────────┐
│8bc713e0│ 88 d7 b7 7d 38 e3 e5 c0 ┊ e2 02 0d 5c 42 93 97 a2 │×××}8×××┊×•_\B×××│
│8bc713f0│ 2c a5 4c 37 4c 61 ab 99 ┊ 46 50 4b 01 02 3f 00 33 │,×L7La××┊FPK••?03│
│8bc71400│ 00 01 00 63 00 b4 a5 25 ┊ 59 00 00 00 00 2c 04 06 │0•0c0××%┊Y0000,••│
│8bc71410│ 00 cd 99 0f 00 10 00 2f ┊ 00 00 00 00 00 00 00 20 │0××•0•0/┊0000000 │
│8bc71420│ 00 00 00 00 00 00 00 66 ┊ 61 6d 69 6c 79 5f 69 6d │0000000f┊amily_im│
│8bc71430│ 61 67 65 2e 6d 73 63 0a ┊ 00 20 00 00 00 00 00 01 │age.msc_┊0 00000•│
│8bc71440│ 00 18 00 1c 21 c4 e4 99 ┊ ff da 01 00 00 00 00 00 │0•0•!×××┊××•00000│
│8bc71450│ 00 00 00 00 00 00 00 00 ┊ 00 00 00 01 99 07 00 02 │00000000┊000•×•0•│
│8bc71460│ 00 41 45 03 08 00 50 4b ┊ 01 02 3f 00 33 00 01 00 │0AE••0PK┊••?030•0│
│8bc71470│ 63 00 bc a5 25 59 00 00 ┊ 00 00 5b 0f 18 00 23 29 │c0××%Y00┊00[••0#)│
│8bc71480│ 5e 00 10 00 2f 00 00 00 ┊ 00 00 00 00 20 00 00 00 │^0•0/000┊0000 000│
│8bc71490│ 65 04 06 00 66 61 6d 69 ┊ 6c 79 5f 69 6d 61 67 65 │e••0fami┊ly_image│
│8bc714a0│ 2e 6f 62 6a 0a 00 20 00 ┊ 00 00 00 00 01 00 18 00 │.obj_0 0┊0000•0•0│
│8bc714b0│ a0 36 78 ed 99 ff da 01 ┊ 00 00 00 00 00 00 00 00 │×6x××××•┊00000000│
│8bc714c0│ 00 00 00 00 00 00 00 00 ┊ 01 99 07 00 02 00 41 45 │00000000┊•×•0•0AE│
│8bc714d0│ 03 08 00 50 4b 05 06 00 ┊ 00 00 00 02 00 02 00 da │••0PK••0┊000•0•0×│
└────────┴─────────────────────────┴─────────────────────────┴────────┴────────┘
```

We found the magic number for a *CDFH* for the file `family_image.msc`. There is a second entry, for `family_image.obj`, followed by the *end of central directory*. We can retrieve, for both files, the size of compressed data. We will need this to be able to extract the otiginal zip from the memory dump.

- `family_image.msc`: `0x6042C` = `394284` bytes
- `family_image.obj`: `0x180F5B` = `1576795` bytes

The total file of the archive is the size of these file + all PKZip headers. The central directory ranges from `0x8bc713f9` to `0x8bc714df`, which make it `230` bytes big. Added to that, the size of a *local file entry*, without variable size fields, is `46` bytes long. If we add `16` bytes for each filename fields (`family_image.msc` and `family_image.obj`), the total files of all PKZip headers is `230 + 46 + 16 + 46 + 16 = 354 bytes`. So the total file of the archive is `394284 + 1576795 + 354` which makes it `0x1e14e9` bytes.

The file size is always part of the metadata. We can search for that number in the memory dump, putting in little-endian form (`0xe9141e`), to see if we can retrieve the metadata of the archive. The number is found 2 times in the file (non-regarding endianness), one being:

```
┌────────┬─────────────────────────┬─────────────────────────┬────────┬────────┐
│05dc6600│ 7f 25 59 20 7f 2e 00 00 ┊ 00 93 86 01 00 00 00 02 │•%Y •.00┊0××•000•│
│05dc6610│ 00 00 00 00 00 00 00 00 ┊ 00 00 00 00 00 00 00 99 │00000000┊0000000×│
│05dc6620│ 53 ee 00 4d 00 69 00 63 ┊ 00 72 00 6f 00 73 00 6f │S×0M0i0c┊0r0o0s0o│
│05dc6630│ 00 66 00 74 00 45 00 64 ┊ 00 67 00 65 00 44 00 6f │0f0t0E0d┊0g0e0D0o│
│05dc6640│ 00 77 00 6e 00 6c 00 6f ┊ 00 61 00 64 00 73 00 00 │0w0n0l0o┊0a0d0s00│
│05dc6650│ 00 18 00 92 00 31 00 00 ┊ 00 00 00 25 59 20 7f 10 │0•0×0100┊000%Y ••│
│05dc6660│ 00 39 31 36 31 37 44 7e ┊ 31 00 00 7a 00 09 00 04 │091617D~┊100z0_0•│
│05dc6670│ 00 ef be 25 59 20 7f 25 ┊ 59 20 7f 2e 00 00 00 94 │0××%Y •%┊Y •.000×│
│05dc6680│ 86 01 00 00 00 04 00 00 ┊ 00 00 00 00 00 00 00 00 │×•000•00┊00000000│
│05dc6690│ 00 00 00 00 00 98 da 9f ┊ 00 39 00 31 00 36 00 31 │00000×××┊09010601│
│05dc66a0│ 00 37 00 64 00 64 00 33 ┊ 00 2d 00 66 00 36 00 32 │070d0d03┊0-0f0602│
│05dc66b0│ 00 66 00 2d 00 34 00 63 ┊ 00 32 00 38 00 2d 00 62 │0f0-040c┊02080-0b│
│05dc66c0│ 00 61 00 37 00 64 00 2d ┊ 00 38 00 37 00 36 00 39 │0a070d0-┊08070609│
│05dc66d0│ 00 32 00 35 00 31 00 30 ┊ 00 34 00 30 00 62 00 33 │02050100┊04000b03│
│05dc66e0│ 00 00 00 18 00 6e 00 32 ┊ 00 e9 14 1e 00 25 59 20 │000•0n02┊0×••0%Y │
│05dc66f0│ 7f 20 00 46 41 4d 49 4c ┊ 59 7e 31 2e 5a 49 50 00 │• 0FAMIL┊Y~1.ZIP0│
│05dc6700│ 00 52 00 09 00 04 00 ef ┊ be 25 59 1c 7f 25 59 20 │0R0_0•0×┊×%Y••%Y │
│05dc6710│ 7f 2e 00 00 00 54 85 01 ┊ 00 00 00 07 00 00 00 00 │•.000T×•┊000•0000│
│05dc6720│ 00 00 00 00 00 00 00 00 ┊ 00 00 00 36 f3 27 00 66 │00000000┊0006×'0f│
│05dc6730│ 00 61 00 6d 00 69 00 6c ┊ 00 79 00 5f 00 69 00 6d │0a0m0i0l┊0y0_0i0m│
│05dc6740│ 00 61 00 67 00 65 00 2e ┊ 00 7a 00 69 00 70 00 00 │0a0g0e0.┊0z0i0p00│
│05dc6750│ 00 1c 00 00 00 00 00 00 ┊ 00 00 00 00 00 00 00 00 │0•000000┊00000000│
│05dc6760│ 00 00 00 00 00 00 00 00 ┊ 00 00 00 00 00 00 00 00 │00000000┊00000000│
│*       │                         ┊                         │        ┊        │
│05dc6800│                         ┊                         │        ┊        │
└────────┴─────────────────────────┴─────────────────────────┴────────┴────────┘
```

and 
















Rather than computing it, we can search up for the 2 *local file headers*. The one of the first file `family_image.msc` will indicate the start of the archive. 


0x8bc713e0- 0x180F5B - 0x6402C 




