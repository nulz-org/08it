// Write the SHA-256 that Ghidra recorded for the imported executable of the
// current program. decompile.py compares it with defs/firmware-images.toml
// before accepting any output of the same headless run.
//
// Usage:
//   tools/ghidra/headless-analyze.sh <proj_dir> <proj> -process <bin> -noanalysis \
//     -readOnly -scriptPath tools/ghidra -postScript ProgramSha256.java <outfile>
import ghidra.app.script.GhidraScript;
import java.io.File;
import java.io.PrintWriter;

public class ProgramSha256 extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("Usage: ProgramSha256.java <outfile>");
        }
        String sha256 = currentProgram.getExecutableSHA256();
        try (PrintWriter writer = new PrintWriter(new File(args[0]))) {
            writer.println(sha256 == null ? "" : sha256.toLowerCase());
        }
        println("V36_PROGRAM_SHA256 " + currentProgram.getName() + " " + sha256);
    }
}
