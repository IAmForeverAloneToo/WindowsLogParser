# Windows Log Parser (WLP)

A portable, offline Windows x64 command-line tool for incident responders. It reads a directory of
already-collected Windows artifacts and produces one forensic timeline, structured errors, and a
coverage report. WLP never collects evidence and never reads live host logs, hives, profiles, disks
or shadow copies.

Work in progress: the first slice (`wlp timeline` for EVTX) is developed on a feature branch.
