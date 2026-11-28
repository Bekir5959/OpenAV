# Harmless Test Simulators

To be added from Phase 4 onwards. Every simulator:

1. refuses to run without the `--i-am-in-a-vm` flag,
2. touches only files in the specified test directory, and only files it **created itself, marked with a signature header**,
3. can undo every change it makes (`--undo`),
4. is not included in the distribution package.

Planned: fake ransomware (reversible XOR), fake persistence (harmless Run key), fake USB spreading, fake infostealer (reading a fake browser DB).
