# README commands, top to bottom, in a new empty venv (Python 3.13.15, MINGW64_NT-10.0-26200), 2026-12-13T17:09Z

$ python -m pip install -q -r requirements.txt

[notice] A new release of pip is available: 26.2.1 -> 26.3.1
[notice] To update, run: python.exe -m pip install --upgrade pip
exit=0

$ python -m pip show volatility3
Name: volatility3
Version: 2.28.2
Summary: Memory forensics framework
Home-page: https://github.com/volatilityfoundation/volatility3/
Author: 
Author-email: Volatility Foundation <volatility@volatilityfoundation.org>
License: VSL
Location: E:\contest-data\1231-volatility\build\fix-111\venv\Lib\site-packages
Requires: pefile
Required-by: 
exit=0

$ vol --offline --quiet -p plugins -f samples/complete.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	16480	provided	file_backed=16384, beyond_eof=0, expected=16384, expected_backed=16384, not_declared=0, outside_plan_backed=0, coverage=100.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x6000	8192	expected	
file-backed	0x9000	0xa000	4096	expected	
exit=0

$ vol --offline --quiet -p plugins -f samples/incomplete.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	8256	provided	file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x5000	4096	expected	
beyond-eof	0x5000	0x6000	4096	expected	
not-declared	0x9000	0xa000	4096	expected	
exit=0

$ vol --offline --quiet -p plugins -f samples/boundary-cut.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	12352	provided	file_backed=12288, beyond_eof=0, expected=16384, expected_backed=12288, not_declared=4096, outside_plan_backed=0, coverage=75.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x6000	8192	expected	
not-declared	0x9000	0xa000	4096	expected	
exit=0

$ vol --offline --quiet -f samples/complete.lime layerwriter --list
Volatility 3 Framework 2.28.2

Layer name	Layer type

base_layer	FileLayer
primary	LimeLayer
exit=0

$ vol --offline --quiet -f samples/incomplete.lime layerwriter --list
Volatility 3 Framework 2.28.2

Layer name	Layer type

base_layer	FileLayer
primary	LimeLayer
exit=0

$ vol --offline --quiet -f samples/boundary-cut.lime layerwriter --list
Volatility 3 Framework 2.28.2

Layer name	Layer type

base_layer	FileLayer
primary	LimeLayer
exit=0

$ vol --offline --quiet -p plugins limecoverage.LimeCoverage --image samples/incomplete.lime --iomem samples/iomem.txt
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	8256	provided	file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x5000	4096	expected	
beyond-eof	0x5000	0x6000	4096	expected	
not-declared	0x9000	0xa000	4096	expected	
exit=0

$ python samples/iomem_to_csv.py samples/iomem.txt > expected.csv
exit=0

$ cat expected.csv
start,length
0x1000,4096
0x4000,8192
0x9000,4096
exit=0

$ vol --offline --quiet -p plugins -f samples/incomplete.lime limecoverage.LimeCoverage --expected expected.csv
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	8256	provided	file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%
file-backed	0x1000	0x2000	4096	expected	
file-backed	0x4000	0x5000	4096	expected	
beyond-eof	0x5000	0x6000	4096	expected	
not-declared	0x9000	0xa000	4096	expected	
exit=0

$ vol -r json --offline --quiet -p plugins -f samples/incomplete.lime limecoverage.LimeCoverage --iomem samples/iomem.txt
Volatility 3 Framework 2.28.2

[
  {
    "Bytes": 8256,
    "Detail": "file_backed=8192, beyond_eof=4096, expected=16384, expected_backed=8192, not_declared=4096, outside_plan_backed=0, coverage=50.00%",
    "PhysicalEndExclusive": null,
    "PhysicalStart": null,
    "Plan": "provided",
    "Status": "image",
    "__children": []
  },
  {
    "Bytes": 4096,
    "Detail": "",
    "PhysicalEndExclusive": 8192,
    "PhysicalStart": 4096,
    "Plan": "expected",
    "Status": "file-backed",
    "__children": []
  },
  {
    "Bytes": 4096,
    "Detail": "",
    "PhysicalEndExclusive": 20480,
    "PhysicalStart": 16384,
    "Plan": "expected",
    "Status": "file-backed",
    "__children": []
  },
  {
    "Bytes": 4096,
    "Detail": "",
    "PhysicalEndExclusive": 24576,
    "PhysicalStart": 20480,
    "Plan": "expected",
    "Status": "beyond-eof",
    "__children": []
  },
  {
    "Bytes": 4096,
    "Detail": "",
    "PhysicalEndExclusive": 40960,
    "PhysicalStart": 36864,
    "Plan": "expected",
    "Status": "not-declared",
    "__children": []
  }
]
exit=0

$ vol --offline --quiet -p plugins -f samples/incomplete.lime limecoverage.LimeCoverage
Volatility 3 Framework 2.28.2

Status	PhysicalStart	PhysicalEndExclusive	Bytes	Plan	Detail

image	N/A	N/A	8256	unknown	file_backed=8192, beyond_eof=4096, expected=unknown, coverage=unknown
file-backed	0x1000	0x2000	4096	unknown	
file-backed	0x4000	0x5000	4096	unknown	
beyond-eof	0x5000	0x6000	4096	unknown	
exit=0

# Expected to fail: a file that is not LiME
$ vol --offline --quiet -p plugins -f samples/expected.csv limecoverage.LimeCoverage
ERROR    volatility3.plugins.limecoverage: LiME Coverage: Expected an uncompressed LiME v1 header at 0x0.
Volatility 3 Framework 2.28.2


Volatility encountered an unexpected situation.


	* Please re-run with -vvv and file a bug with the output at https://github.com/volatilityfoundation/volatility3/issues

No further results will be produced
exit=1

$ python -m unittest discover tests
...................sssssss....
----------------------------------------------------------------------
Ran 30 tests in 22.734s

OK (skipped=7)
exit=0

