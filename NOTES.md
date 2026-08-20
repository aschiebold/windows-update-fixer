# Notes

## Origin (2026-08-20)

Stuck update on an Insider Dev machine (Windows 11 26H2, build 26300.9032):

- Title: Windows 11 Insider Preview Feature Update (26340.9212)
- Error: 0xC1900401
- Event 31: "Windows Update failed to download an update"

Day before, the same flight partially applied (SSU + .NET succeeded; LCU KB5124038 / GDR KB5122776 failed with 0x8024200D). That left sandbox `SoftwareDistribution\Download\8355712c783170e1` with:

- CompDBsExpanded=1, ExpansionComplete=0, StagingDone=1, ErrorCode=C1900401
- AggregatedMetadata.cab present, **zero** expanded CompDB files
- Empty ActionList Downloads/Plan/Actions

Deleting that sandbox and restarting WU services unstuck it. CompDBs extracted (721 files), ActionList grew to 4 packages, GenerateDownloadRequest returned 0x0.

Default script path is that targeted cleanup. `-ResetAll` is the follow-up for 0x8024200D / a still-stuck cache.
