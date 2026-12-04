# PTS media worker

Source for the PTS Library GitHub Actions media worker. It probes, downloads
(including byte-range ZIP extraction), encodes and uploads one job at a time.

This repository contains no credentials. The workflow that runs it is installed
by the PTS Library control plane in each account's `pts-media-pipeline`
repository, with the job-scoped token supplied as a repository secret.
