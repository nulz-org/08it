// Decompile selected functions to C pseudocode with Ghidra's native
// decompiler in headless mode.
//
// Usage:
//   -postScript DecompileFunctions.java <out_dir> <addr_hex> [<addr_hex> ...]
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.File;
import java.io.PrintWriter;

public class DecompileFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr(
                "Usage: DecompileFunctions.java <out_dir> "
                + "<addr_hex> [<addr_hex> ...]"
            );
            return;
        }

        File output = new File(args[0]);
        if (!output.exists() && !output.mkdirs()) {
            throw new IllegalArgumentException(
                "cannot create output directory " + output
            );
        }

        DecompileOptions options = new DecompileOptions();
        options.setMaxPayloadMBytes(256);
        DecompInterface decompiler = new DecompInterface();
        decompiler.setOptions(options);
        if (!decompiler.openProgram(currentProgram)) {
            throw new IllegalStateException("cannot open program in decompiler");
        }

        int written = 0;
        try {
            for (int index = 1; index < args.length; index++) {
                Address entry;
                try {
                    entry = currentProgram.getAddressFactory()
                        .getDefaultAddressSpace()
                        .getAddress(Long.parseLong(args[index], 16));
                } catch (RuntimeException error) {
                    printerr("V36_DECOMP invalid address " + args[index]);
                    continue;
                }

                Function function = getFunctionAt(entry);
                if (function == null) {
                    printerr("V36_DECOMP no function at " + entry);
                    continue;
                }

                DecompileResults result = decompiler.decompileFunction(
                    function,
                    240,
                    monitor
                );
                String source = result.decompileCompleted()
                    ? result.getDecompiledFunction().getC()
                    : "// decompile failed: " + result.getErrorMessage();
                File path = new File(
                    output,
                    String.format(
                        "decomp_%08x.c",
                        entry.getOffset() & 0xffffffffL
                    )
                );
                try (PrintWriter writer = new PrintWriter(path)) {
                    writer.println(
                        "// " + function.getName() + " @ " + entry
                        + " size=" + function.getBody().getNumAddresses()
                    );
                    writer.println(source);
                }
                written++;
            }
        } finally {
            decompiler.dispose();
        }

        println("V36_DECOMP wrote=" + written + " dir=" + output);
    }
}
