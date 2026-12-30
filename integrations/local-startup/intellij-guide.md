# IntelliJ IDEA / Android Studio — Before Launch Integration

Run `vuln-analyzer` automatically every time you click **Run / Debug** on your Spring Boot, Kotlin, or Java application:

1. Open **Run → Edit Configurations...** and select your app configuration.
2. Scroll to **Before launch** → click **+** → **Run External Tool** → click **+** to add a new tool:
   - **Name**: `vuln-analyzer (pre-start)`
   - **Program**: `node`
   - **Arguments**: `C:\path\to\vuln-analyzer\bin\vuln-analyzer.mjs "$ProjectFileDir$" --pre-start --fail-on high`
   - **Working directory**: `$ProjectFileDir$`
3. Save and click **Run**.

### Tips
- Add `--warn-only` during active debugging if you want to see findings without blocking startup.
- Add `--interactive` when running in a terminal to get a `[y/N]` override prompt.
- Repeated launches with no file changes reuse the mtime/size cache automatically (`--no-cache` forces a fresh scan).
