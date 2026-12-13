# A coverage check before the first forensic query

When a memory query returns no rows, the analyst must decide how much weight to give that result. "The process was not running" and "the page holding it was never captured" look the same in plugin output. Volatility gives no early warning: its LiME layer trusts the headers, so a file that ends inside a declared range opens normally and only fails later, at whichever read happens to touch the missing bytes. A file that stops between two ranges is a perfectly well-formed LiME file and never fails at all.

LiME Coverage moves that question to the start of the investigation. It compares three things that are all available at intake: the System RAM map saved at acquisition (`/proc/iomem`), the ranges the LiME headers declare, and the bytes that actually exist before the end of the file. The answer is a list of physical ranges with a status and a byte count, plus one coverage figure that never rounds a gap up to 100%.

## Two different gaps, two different actions

- **`beyond-eof`: the file ends inside a declared range.** A network transfer (`path=tcp:4444`) that drops, a disk that fills, or a copy interrupted on the way to the lab all leave a header whose payload is short. The header is evidence that LiME meant to write those bytes, so the fix is to find a complete copy or re-acquire. In `samples/incomplete.lime` the second range is declared through `0x5fff` and the file ends at `0x5000`. In the real capture `real-interrupted.lime`, a TCP transfer dropped at 700 MiB, the second header declares RAM up to `0x3ffdbfff` and the file ends at `0x2bc613c0`: 339,192,896 bytes short.
- **`not-declared`: a RAM range has no header at all.** LiME writes one header and payload per top-level System RAM range, in address order. When the output stops exactly at the end of a payload, the result is a valid LiME file with the last ranges silently missing. `samples/boundary-cut.lime` shows this: the built-in layer opens it without complaint, and only the saved `/proc/iomem` reveals that `0x9000–0x9fff` is absent. The same shape appears when someone copies only some segments out of a large image, for example the low 4 GiB, to pass to a colleague. Here the file is internally consistent, so the action is to ask where the rest of the acquisition went. `real-boundary-cut.lime` is the real case: a 2 GiB machine whose image stops after the range below 4 GiB. Volatility opens it as a normal LiME layer, the plugin without a RAM map sees two whole ranges, and with the saved `/proc/iomem` it reports 1,073,741,824 bytes `not-declared`, 49.98% coverage.

A single percentage would hide that distinction, so the plugin reports each gap with its addresses and byte count, and the totals in one line for the intake log.

## Why it belongs in Volatility

- **Every Linux memory investigation starts with this step.** btf2json showed that improving the preparation step helps every later plugin. Coverage is the same kind of step: it decides how much every later empty result is worth.
- **It is native to Volatility.** It runs with `vol -f`, uses the layer Volatility has already stacked and walks down to the file through the layer API. It needs no symbols, so it works on the day the image arrives, before a matching ISF exists.
- **It closes the loop with the acquisition record.** `--iomem` reads `/proc/iomem` as saved, and `samples/iomem_to_csv.py` converts it, or `linux.iomem` output, without Volatility on the acquisition host.
- **It does not give up on the most common failure.** A file cut inside a header still yields every range before the cut and a `truncated-header` row, where the built-in stacker silently declines the file.
- **The output is auditable.** The JSON renderer gives the same rows with integer addresses, ready to attach to an intake record or a report. Coverage rounds down, so `100.00%` is a guarantee, not an approximation.
- **It is checked against real acquisitions.** A complete LiME capture of a 2 GiB machine, an interrupted one and a boundary cut give exactly the byte counts worked out by hand from `/proc/iomem` and the cut position (VALIDATION.md). The images are published, so the numbers can be reproduced.

The included samples run through the Volatility command line without kernel symbols, external services or personal data, and the 30 tests reproduce every row of the behaviour table in the README and the real-capture numbers.
