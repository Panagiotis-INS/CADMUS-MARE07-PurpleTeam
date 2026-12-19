# Module 4 — State Snapshot

**Purpose:** capture the exact state of the Module 4 work so it can be verified
or restored. Written at the end of the SysWhispers3 (Chapter 4 / Lab 4) build.

**Snapshot taken:** after the operator commit `2ab1dc9 "AAAAAAAAAAA"`
(the `private/Module4/OLD/` restructure), with all uncommitted work below.

> ⚠️ **This file lives inside the tree it describes.** Its own hash is therefore
> not listed in the manifest — everything else is.

---

## 1. Git state at snapshot

| Field | Value |
|---|---|
| Branch | `main` |
| HEAD | `2ab1dc9` — *AAAAAAAAAAA* (operator: moved samples to `private/Module4/OLD/`) |
| Working tree | **dirty** — 11 entries, listed in §2 |
| Remote | `origin/main` |

Nothing from this session has been committed. The snapshot is reproducible
either by committing §2 or by `git stash`-ing it aside.

---

## 2. Uncommitted work (11 entries)

### Modified (`M`) — 6

| File | What changed |
|---|---|
| `private/Module4/Assets/LINKS.md` | SysWhispers3 row corrected (`klezvirus`→`klezVirus`), dead blog URL replaced with verified `posts/NoSysWhispers/` |
| `private/Module4/README.md` | Chapter 4 row added to structure table; Lab 4 + Sample3 rows added; **5 broken links repaired** (`Challenges/*` → `samples/Module4/SampleN/`, `../SampleN/` → `OLD/SampleN/`) |
| `private/Module4/Solutions/INSTRUCTOR_GUIDE.md` | Sample3 row in overview; Lab 4 marking row; full **Lab 4 answer key** + build-tree notes |
| `private/Module4/Theory/03_Indirect_Calls/theory.md` | "Part 3 of 3" → "Part 3 of 4"; forward link to Chapter 4 |
| `samples/Module4/Sample1/CHALLENGE.md` | stale `NEW/Challenges/Direct_Odd_Loader` setup path → `Sample1/`; `direct_odd_loader.exe` → `sample1.exe` |
| `samples/Module4/Sample2/CHALLENGE.md` | stale setup path → `Sample2/`; YARA rule path → `~/triage/lab2/sample1.yar`; binary renamed |

### Untracked (`??`) — 5

| Path | What it is |
|---|---|
| `Modules.md` | 8-module course outline (operator-authored; Module 4 now lists SysWhispers3) |
| `private/Module4/Theory/04_SysWhispers3/` | **new** Chapter 4 theory (`theory.md`) |
| `private/Module4/Sample3/` | **new** instructor build tree (`build/` + `flag.secret`) |
| `private/Module4/Tools/sw3_to_gas.py` | **new** MASM→AT&T translator for SysWhispers3 mingw output |
| `samples/Module4/Sample3/` | **new** student artifact (`syswhispers3_loader.exe` + `CHALLENGE.md`) |

---

## 3. What Chapter 4 / Lab 4 consists of

| Artefact | Path | Role |
|---|---|---|
| Theory | `private/Module4/Theory/04_SysWhispers3/theory.md` | 4th and final chapter of Module 4 |
| Lab brief | `samples/Module4/Sample3/CHALLENGE.md` | student-facing, 6 tasks, 100 pts |
| Student binary | `samples/Module4/Sample3/syswhispers3_loader.exe` | `METHOD=jumper`, 46,080 B |
| Answer key | `private/Module4/Solutions/INSTRUCTOR_GUIDE.md` §Lab 4 | flag + per-task marking |
| Build tree | `private/Module4/Sample3/build/` | Makefile, loader.c, payload.h, flag.secret |
| Translator | `private/Module4/Tools/sw3_to_gas.py` | required to build mingw output |

**Scope constraint honoured:** SysWhispers3 **only**. SysWhispers2/v1 appear in
the lineage table and links — they are not taught, and no lab covers them.

---

## 4. Verified facts (re-check these after any restore)

| Claim | Value | How verified |
|---|---|---|
| Sample1 hash | `517a036b…3e96` | `sha256sum` |
| Sample2 hash | `aa3d3424…60db` | `sha256sum` |
| **Sample3 hash** | `efea9e5c5e2f95e82145de8886cdbfd91eb6d93a267f300ca7a0768a19f564b2` | `sha256sum` |
| Sample3 flag | `CTF{5w3_6en3r473d_5y5c4ll5}` | decoded from shipped binary, key `0xecd54ba065e8697c` |
| Sample3 `0F 05` pairs | **2** (both data: imm32 `0x50f` in `SW3_GetSyscallAddress`) | byte count + `objdump` |
| Sample3 `41 FF E3` (`jmp r11`) | **5** (1 per stub) | byte count |
| Chapter 2 stub template in Sample3 | **0** matches | byte count |
| Builds verified | `embedded`, `jumper`, `jumper_randomized` | `make METHOD=…` → `RESULT: PASS` |
| Build **not** possible | `egg_hunter` | upstream: `Egg-Hunter not compatible with MinGW` |
| SysWhispers3 links | both HTTP 200 | `curl` |

---

## 5. Restore procedure

### 5a. Verify current state against this snapshot

Self-contained — extracts the manifest from §6, rehashes the tree, and diffs.
`State.md` is excluded from both sides because it contains the manifest.

```bash
cd /home/neuro/Documents/CADMUS-MARE07-PurpleTeam

awk '/^## 6\. File manifest/,/^## 7\./' private/Module4/State.md \
  | grep '^| `' \
  | sed 's/^| `\([^`]*\)` | `\([^`]*\)` |$/\1\t\2/' \
  | sed 's|^\./||' \
  | grep -v 'private/Module4/State.md' \
  | sort > /tmp/snapshot.tsv

find . -path ./.git -prune -o -type f -print \
  | sed 's|^\./||' \
  | grep -v 'private/Module4/State.md' \
  | sort \
  | while read -r f; do printf '%s\t%s\n' "$f" "$(sha256sum "$f" | cut -d' ' -f1)"; done \
  > /tmp/now.tsv

if diff -u /tmp/snapshot.tsv /tmp/now.tsv; then
  echo "STATE MATCHES SNAPSHOT ($(wc -l < /tmp/now.tsv) files)"
else
  echo "DRIFT DETECTED (see diff above)"
fi
```

Expected on a clean restore: `STATE MATCHES SNAPSHOT (98 files)`.

### 5b. Restore from git (only recovers committed state)

```bash
git restore .                 # revert the 6 modified files
git clean -fd Modules.md \
             private/Module4/Theory/04_SysWhispers3 \
             private/Module4/Sample3 \
             private/Module4/Tools/sw3_to_gas.py \
             samples/Module4/Sample3
```

> This returns the tree to commit `2ab1dc9` — i.e. **without** Chapter 4. To
> also drop the two later operator commits, `git reset --hard 2ab1dc9`.

### 5c. Rebuild the binary (if only the artifact is lost)

```bash
git clone --depth 1 https://github.com/klezVirus/SysWhispers3.git ~/SysWhispers3
cd private/Module4/Sample3/build
echo 'CTF{5w3_6en3r473d_5y5c4ll5}' > flag.secret
make METHOD=jumper            # expects RESULT: PASS
sha256sum syswhispers3_loader.exe
# expect efea9e5c…f564b2 — if it differs, the toolchain or SysWhispers3
# upstream changed. That is a finding, not a build quirk.
```

**Caveat:** the hash is reproducible only with the same mingw-w64 GCC and the
same SysWhispers3 commit. `SW3_SEED` and the per-function hashes are random per
generation, so **the flag stays the same but the binary hash will not
reproduce** if SysWhispers3 upstream changes its RNG or template. Treat the
recorded hash as a fingerprint of *this* artifact, not a guarantee.

---

## 6. File manifest (98 files)


| Path | SHA-256 |
|---|---|
| `./.claude/settings.local.json` | `ee6d1034985be06dde6005c06f88905313a86b286452e8756a977a6cdf55fcbb` |
| `./LICENSE` | `8486a10c4393cee1c25392769ddd3b2d6c242d6ec7928e1414efff7dfb2f07ef` |
| `./Modules.md` | `d9a3e9b63bbaf70635d8a3f0fd4377d07be33fdbcb649e5549d7a066aff3eca9` |
| `./private/Module4/Assets/Docs/BENIGN_PAYLOAD.md` | `2b5a182d1a6c845fc0d514149ee7076598683c769a5072006cefcf6bf705fd90` |
| `./private/Module4/Assets/LINKS.md` | `990db8f7bece899d252f2939b4f1b0b6273f3e8844ddb9e16b1e5d98e2cc3264` |
| `./private/Module4/hellsgate.h` | `57a3f00918b166067793adc01ae24fc616ae274e538f80f3d18fcaa025b4d5fa` |
| `./private/Module4/OLD/Sample1/_build/direct_odd_loader.exe` | `517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96` |
| `./private/Module4/OLD/Sample1/_build/flag_blob.h` | `18492a1a38cb873799b28934ab828c9c57e2b05d0dd0d9a5586f22b5a6af1814` |
| `./private/Module4/OLD/Sample1/_build/flag.secret` | `0a661de8e89380949be3147990eb6a350cb3a4418c90ec17847358b3279f5896` |
| `./private/Module4/OLD/Sample1/_build/loader.c` | `c9d7158bd9da7fbf701f6abed08eed8aa4d9f237ecbddaab4061140e143dc1d2` |
| `./private/Module4/OLD/Sample1/_build/loader.o` | `28da957c217d8d9115d99f93d7de6ddb88416ab7a1677d475f2f18bbc2cc80fd` |
| `./private/Module4/OLD/Sample1/_build/Makefile` | `b7493b8ab73a32593b2ca7f7970b5302fc2acbbc8695ce78bcf6ee1166311cee` |
| `./private/Module4/OLD/Sample1/_build/payload.bin` | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` |
| `./private/Module4/OLD/Sample1/_build/payload.h` | `50f84184cd1fd80a52ffd84f32416dbaa21ae9441ff25869687e4110060b8ea9` |
| `./private/Module4/OLD/Sample1/_build/syscall_stubs.asm` | `ff71cffd07361b1413be5723a39d3d20d86c6fc99e9b345121cea00a4acee114` |
| `./private/Module4/OLD/Sample1/_build/syscall_stubs.o` | `30255d14aafb79718bdce84e1af4ce82f5e777b2518b82becb2c874a4c9d9307` |
| `./private/Module4/OLD/Sample1/hellsgate.h` | `08753a2acab4143fa5a352110ced342da24bcbcce5cd8f9b2b0fc3312d10045a` |
| `./private/Module4/OLD/Sample1/loader.c` | `638edeecb64c1fca1ae044b3bf1d8a947f8b4af22907c4e0a646aabc1c2288d0` |
| `./private/Module4/OLD/Sample1/loader.o` | `44848e3030dd2e8bad35e7d752a52d967ac592f2a1d8b8a53b6ddd5998e1dfdb` |
| `./private/Module4/OLD/Sample1/Makefile` | `616a889325d4214e30e08da40a7519c8414e0171c0b22bd805e620e592f8d100` |
| `./private/Module4/OLD/Sample1/mkpayload.py` | `e95097aabb30c9d8f26e463f736c276bb6cac8889c2fae641e24675031aaabe7` |
| `./private/Module4/OLD/Sample1/payload.bin` | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` |
| `./private/Module4/OLD/Sample1/payload.h` | `50f84184cd1fd80a52ffd84f32416dbaa21ae9441ff25869687e4110060b8ea9` |
| `./private/Module4/OLD/Sample1/README.md` | `78c0304834e6c88c7f142097835879621f348065be63c89bd8ee215e6fa86415` |
| `./private/Module4/OLD/Sample1/sample1.exe` | `7177628513d77744e0734440480dfec15f5a6336dd6b799caa5a1fb3524c439d` |
| `./private/Module4/OLD/Sample1/syscalls.asm` | `0218ce6e830c35574aea7dab01e4bd32123c3b2e481c693058f4f819c2a7ce9b` |
| `./private/Module4/OLD/Sample1/syscalls.o` | `30255d14aafb79718bdce84e1af4ce82f5e777b2518b82becb2c874a4c9d9307` |
| `./private/Module4/OLD/Sample2/_build/flag_blob.h` | `1ef4868e97961364285af56b01390337562a9b2c57ce332bf7634bd27a68e541` |
| `./private/Module4/OLD/Sample2/_build/flag.secret` | `e161609d29ff1ada8613253a22bbd58f87d41246407aac4f6d54716bf6cc16fe` |
| `./private/Module4/OLD/Sample2/_build/indirect_payload.exe` | `aa3d3424a7995ef6069bf8f5dd538d74315a8c1591e85ad14811d623077760db` |
| `./private/Module4/OLD/Sample2/_build/loader.c` | `926eed4099afd9a8d2ef13abbd2617473851c68e5738a107931ce25bef372ad1` |
| `./private/Module4/OLD/Sample2/_build/loader.o` | `77aa8e3816bb3804caa237a8d23435f13ba5ed02acb33ffc0c15631bf3e49c58` |
| `./private/Module4/OLD/Sample2/_build/Makefile` | `a6e138e4e47566c2aa69bddfc4685d7da2af572750c490bf024b6997347aff17` |
| `./private/Module4/OLD/Sample2/_build/payload.bin` | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` |
| `./private/Module4/OLD/Sample2/_build/payload.h` | `50f84184cd1fd80a52ffd84f32416dbaa21ae9441ff25869687e4110060b8ea9` |
| `./private/Module4/OLD/Sample2/_build/syscall_trampoline.asm` | `5934263ddd44c05a1480c22316db7874149eb2643dbfdf2bc223a5592165308f` |
| `./private/Module4/OLD/Sample2/_build/syscall_trampoline.o` | `60cab11a19c266c7fd5f5995c683953083f1b749c6477386e8e95d032b094e25` |
| `./private/Module4/OLD/Sample2/hellsgate.h` | `ab2a2f70ef1753aefa0a2334b568b21a4b4fa3eb6540b42a3b76e06f072cd66e` |
| `./private/Module4/OLD/Sample2/loader.c` | `6b440be380c3cca8d4eb4f0849c5f357e5108a36df91a4a0586577782512a78f` |
| `./private/Module4/OLD/Sample2/loader.o` | `9ba3b3419f6e517cfd8a010a2a627d0f16f0487cff9af951f2a2200ada5e6aa9` |
| `./private/Module4/OLD/Sample2/Makefile` | `45d9f02ad3f7ef75cfd1c9415afa2267da6f05f5d0ccc9521da22ffa9a7096ee` |
| `./private/Module4/OLD/Sample2/mkpayload.py` | `e95097aabb30c9d8f26e463f736c276bb6cac8889c2fae641e24675031aaabe7` |
| `./private/Module4/OLD/Sample2/payload.bin` | `68f32dc0a7fc06a2b8f3af7784bd410f6d10ac8346ca8a50df7d2515b0fd89d8` |
| `./private/Module4/OLD/Sample2/payload.h` | `50f84184cd1fd80a52ffd84f32416dbaa21ae9441ff25869687e4110060b8ea9` |
| `./private/Module4/OLD/Sample2/README.md` | `8a6f56f0d3daf9adfbabc2235e7a340eaf94f73b5a1b130dd14ad07f3e48c570` |
| `./private/Module4/OLD/Sample2/sample2.exe` | `ecc78aa79a91d68daa6c5c70f7fdd25574a5cb04a2af774d3b23b47816f5f315` |
| `./private/Module4/OLD/Sample2/syscalls.asm` | `d5e321641b58fea5563c6d333731f89c81ca15eb03b21d535cc3b900c38317a0` |
| `./private/Module4/OLD/Sample2/syscalls.o` | `60cab11a19c266c7fd5f5995c683953083f1b749c6477386e8e95d032b094e25` |
| `./private/Module4/Quiz/Quiz_01_Windows_Calls_ANSWERS.md` | `51269635bebb23138b8f2d9413fc8777f113f24cbc4716855c509b4416caeaa5` |
| `./private/Module4/Quiz/Quiz_01_Windows_Calls.md` | `63b4fe7d0e1fdb9300105076bba73c719997bd0c3b984dea661f31dc54b23228` |
| `./private/Module4/README.md` | `d730b6a21521179f4cd83b6db458ddc3acbea6a986bed849b6e2c4a84f1d6f18` |
| `./private/Module4/Sample3/build/flag_blob.h` | `0f437be9697d3ad0fcae7d7de4eb29db9cacc4ed93218b97c8ff6df6b1261b4f` |
| `./private/Module4/Sample3/build/flag.secret` | `e0005859ba6f7e6c7d11e2807c801b2d39071cb7df40ed0333d810d410938602` |
| `./private/Module4/Sample3/build/loader.c` | `24643e94322cc0458bf20ef3657b8ea6a7d62a64575efbbfd55aa6c3548ab95f` |
| `./private/Module4/Sample3/build/loader.o` | `ab27565ea5cf077d18431fba5f76941304be21cf39eecde886bbcec25586103a` |
| `./private/Module4/Sample3/build/Makefile` | `9ad1a13117fbd9ecc0064884a3708461ccfcc7435d2e9a912c29a92fb2054f0e` |
| `./private/Module4/Sample3/build/payload.h` | `bfc99919104b39bbd83d3cf493366b318ddecb796a2f42bb8620d3d50d8d4f0b` |
| `./private/Module4/Sample3/build/sw3_syscalls.c` | `e604ed19cfcaa5026a7ae8ca351cacf1d862f721f1c1d026ee5ea9f2081f38f4` |
| `./private/Module4/Sample3/build/sw3_syscalls_gas.c` | `0443ef54ae874f71cef90f6e4d63d4bc1dc449849caa639f6e93b83683db7c16` |
| `./private/Module4/Sample3/build/sw3_syscalls.h` | `50091cf93f63bf2427f372426f9f9fa51b43a99441091426902fd1ea33307ca7` |
| `./private/Module4/Sample3/build/sw3_syscalls.o` | `0148dad72125dfef2f16f1b60cfcb7f54b1bba2843985698b76df086015f910c` |
| `./private/Module4/Sample3/build/syswhispers3_loader.exe` | `efea9e5c5e2f95e82145de8886cdbfd91eb6d93a267f300ca7a0768a19f564b2` |
| `./private/Module4/Solutions/INSTRUCTOR_GUIDE.md` | `092135196d172e27076b4a8370e5d57a0f1b98ecec3c689d5bfed84de4f7105e` |
| `./private/Module4/Solutions/REA_WRITEUP.md` | `a45f000c3ec03d3e507d99a3cc98e98536e77e88dffa1a719c91037ae80fd3ca` |
| `./private/Module4/Theory/01_Windows_Calls/theory.md` | `05ea647879ee5eac429b44d5c2a22c1cbca7f84629fd047e6c261d55f08c9718` |
| `./private/Module4/Theory/02_Direct_Calls/theory.md` | `d7cfe85714f5408a4d43e00c065fdaea101592eb01de960935a1026b7469fe7f` |
| `./private/Module4/Theory/03_Indirect_Calls/theory.md` | `d1657e2adb1607c0517f86539f2ea2179c9cf1112b1d03a121c7b3072e3532e2` |
| `./private/Module4/Theory/04_SysWhispers3/theory.md` | `868b6ae892a9a97730da5ca0b727d279a78963b1f441105f0dab2be2b87e8205` |
| `./private/Module4/Theory/img/01_win_api_call_chain.mmd` | `9cbcfccf6f7cb02d0aaf466077c6a81a67ea66b94fd5d65b7a1dd1395030179e` |
| `./private/Module4/Theory/img/01_win_api_call_chain.png` | `bfd1a5c4d80a98e0e80bac860e346d12e63ddec8e79718eabb9db524917e66d2` |
| `./private/Module4/Theory/img/02_ssn_stub_anatomy.mmd` | `e9420967e94d74e7e08b06bd323d3d877b20c019548b279bc2a4bc946c898921` |
| `./private/Module4/Theory/img/02_ssn_stub_anatomy.png` | `040f12330964dd5e2f0d8d0b66bd2af6b5efaa6af289eeae293751a68cfe8716` |
| `./private/Module4/Theory/img/03_direct_syscall_flow.mmd` | `d5696f35870644b4edc7ea265239082cf898ad9e455baa0ac7e57939c1b3b71f` |
| `./private/Module4/Theory/img/03_direct_syscall_flow.png` | `8ffaa0ba5c7425873e7eb997f6b42342f4842e116dc8f1aaf7673078cdc230e4` |
| `./private/Module4/Theory/img/04_indirect_syscall_flow.mmd` | `51a533aa5d9b02faa8eb2ca2f9a7ea21b5ffb0b553bf7b137b73c3448c8dd3fc` |
| `./private/Module4/Theory/img/04_indirect_syscall_flow.png` | `a2a25474fdfc294a13fac9635f016aa59eb97f58c38f0d53c29d72f69995ae3d` |
| `./private/Module4/Theory/img/05_direct_vs_indirect.mmd` | `47b08b041513a3363da7d94007e45f29e552c030b04eda984c1d5ab784c44840` |
| `./private/Module4/Theory/img/05_direct_vs_indirect.png` | `11fec28e8031ca72dcab87766b66ee0454cabd92824681d4d333610889a9ee74` |
| `./private/Module4/Theory/img/06_detection_surface.mmd` | `d1670ec36f94f0f90dfc62acebff92ac6c291e8832a883803fbfc55b7f11d9f8` |
| `./private/Module4/Theory/img/06_detection_surface.png` | `7305f60c831532fd67a2d17f3d0babf7a1b4d85db318e64ab5c2135448ccf221` |
| `./private/Module4/Tools/embed_flag.py` | `2f780cbe1dd098681ee30424acd6d54eb5d7b978fc44cea8e7063de21b0a4dae` |
| `./private/Module4/Tools/mkpayload.py` | `e95097aabb30c9d8f26e463f736c276bb6cac8889c2fae641e24675031aaabe7` |
| `./private/Module4/Tools/postbuild_verify.py` | `261582cc5da725dc73ee3a4a6acaf8a30335a1000c1d702210a84ce4f86da14c` |
| `./private/Module4/Tools/sw3_to_gas.py` | `70ae5417589a68f878c89eff6f3537a898fefc1ad6ee07eca86d3487db3ff584` |
| `./private/Module4/Tools/triage.py` | `7e384639e03144fc230a574578be503a8461b7bfc5d30236590953a3514e59c9` |
| `./provisioning/group_vars/all.yml` | `8f9424ce0bc84279ae3a5c6dd57164e6b09128b0827dd7d7efbdcb8a7fdfe095` |
| `./provisioning/playbook.yml` | `6cb4db201c96c29d3405bfe7315d532d38b39dd5c7027f2ca44d3c6a854f06f2` |
| `./provisioning/requirements.yml` | `afe4fe50c64d14d4e93e3b57e84c465539fe5f982c8947ac07783cb39d4dc9a7` |
| `./README.md` | `db18d27b1258794394dbbfb3da1fad07f037487069763271f665d51c538d9803` |
| `./samples/.gitkeep` | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `./samples/Module4/Sample1/CHALLENGE.md` | `773ce13d419103408a317c9c37d1c35f466d0a688efe129763e7a71e708895ff` |
| `./samples/Module4/Sample1/sample1.exe` | `517a036ba15bb4fbd36d0450fa2d52cdc2979367eaa44180c9e86b19d3ae3e96` |
| `./samples/Module4/Sample2/CHALLENGE.md` | `3b9c5e604ba7984a24fe34a6c378d3c38b5e2ba31b920d8ab3b8e3522e10fd64` |
| `./samples/Module4/Sample2/sample2.exe` | `aa3d3424a7995ef6069bf8f5dd538d74315a8c1591e85ad14811d623077760db` |
| `./samples/Module4/Sample3/CHALLENGE.md` | `5c19ff8b8fcacb9168814c8a777cc79ca6c210780eb65c35480254f242d0ca8a` |
| `./samples/Module4/Sample3/syswhispers3_loader.exe` | `efea9e5c5e2f95e82145de8886cdbfd91eb6d93a267f300ca7a0768a19f564b2` |
| `./topology.yml` | `d6ceba6aa1cccf39eccba26c288b7dab59e983b703c4d059835a71232c2eebde` |
| `./variables.yml` | `7bb38ca58a13f3c39aca1fefef3cc1a24c63e5802b8ca2c7c295d86a771fe2e8` |

---

## 7. Known open items

1. **Nothing is committed.** All of §2 is uncommitted work. Decide whether to
   commit as one change or split (`samples/` student artifacts vs `private/`
   instructor tree vs `Tools/` + theory).
2. **`flag.secret` files are untracked but not gitignored.** There is no
   `.gitignore` in the repo. Real flags sit on disk protected only by never
   having been `git add`-ed. Worth adding `.gitignore` entries for
   `flag.secret`, `*.o`, and the generated `sw3_syscalls*.{c,h}`.
3. **`SW3_DIR` is external.** The SysWhispers3 checkout is *not* vendored; the
   build tree references `$(HOME)/SysWhispers3` by default. Restoring the build
   on a fresh machine requires the clone in §5c.
4. **`egg_hunter` is unbuildable with MinGW** (upstream limitation, documented
   in theory §4.3 and the instructor guide). No action needed unless you want
   an MSVC variant — that would require a Windows build host.
5. **`templates`/doc duplication.** `private/Module4/OLD/` now holds the
   pre-restructure Samples **and** their `_build/` trees, which duplicate
   `Sample3/build/` tooling. If `OLD/` is genuinely historical, consider
   archiving it outside the module to reduce restore ambiguity.
6. **Lab 2/3/4 numbers changed silently.** Old `sample1.exe` (45,568 B, direct)
   was replaced at the tracked path by the challenge build (46,080 B) and then
   restored-moved to `OLD/`. Confirm which binary you intend students to
   receive before shipping.

---

*Snapshot generated from a live `sha256sum` pass over the working tree; every
row in §6 was computed, not transcribed.*
