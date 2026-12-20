# Jwttool Module Tests

<p align="center"><img src=".github/readme/card.png" width="100%" alt="JWT module tests for Blazium Engine"></p>

**JWT:** Create, sign, decode and verify JSON Web Tokens.

Main classes: `JWT`, `JWTBuilder`, `DecodedJWT`.

## Watch it run

<a href="https://github.com/blazium-games/blazium-assets/blob/main/Marketing/Videos/modules/module-jwttool-walkthrough.mp4"><img src=".github/readme/results.png" width="100%" alt="The JWT tests running on Blazium 0.9.83"></a>

Recorded on 2026-12-19 with the released Blazium 0.9.83 editor for Windows (Godot 4.8 line): **19 tests, 104 checks, none failing.** [Watch the walkthrough](https://github.com/blazium-games/blazium-assets/blob/main/Marketing/Videos/modules/module-jwttool-walkthrough.mp4) (27 s). It shows the test files, the code of one test and the real run, with nothing typed by hand.

Run the same tests yourself from this folder. The [Blazium CLI](https://blazium.app/download/cli) downloads the exact editor version and gives you its path, so you test on the same build as the recording:

```bash
blazium-cli install 0.9.83
"$(blazium-cli editors path 0.9.83)" --headless --path . -s run_tests.gd
```

In PowerShell:

```powershell
blazium-cli install 0.9.83
& (blazium-cli editors path 0.9.83) --headless --path . -s run_tests.gd
```

To try another build, install it by version number (`blazium-cli install <version>`) and pass that number to `editors path`. `blazium-cli editors` lists what you have installed.

Read more: [JWT on the Blazium blog](https://blazium.app/news/jwttool-module).
