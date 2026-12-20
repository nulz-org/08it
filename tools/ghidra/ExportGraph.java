// Export the current program function and resolved-call structure for the
// reproducible Memgraph projection. Java GhidraScript; headless execution does
// not require PyGhidra.
//
// Usage:
//   tools/ghidra/headless-analyze.sh <project-dir> <project-name> \
//     -process <program> -noanalysis -scriptPath tools/ghidra \
//     -postScript ExportGraph.java <output-directory>
//
// Writes program.csv, funcs.csv, and calls.csv. Only 32-bit memory-space entry
// points are exported. Addresses are eight lowercase hexadecimal digits
// without 0x. program.csv binds the export to Ghidra's imported executable
// SHA-256 and language identity.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import java.io.File;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;
import java.util.TreeSet;

public class ExportGraph extends GhidraScript {
    private String addressKey(Address address) {
        if (address == null || !address.isMemoryAddress()) {
            return null;
        }
        long offset = address.getUnsignedOffset();
        if ((offset & ~0xffffffffL) != 0) {
            return null;
        }
        return String.format("%08x", offset);
    }

    private String csv(String value) {
        return "\"" + value.replace("\"", "'") + "\"";
    }

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 1) {
            throw new IllegalArgumentException("expected output directory");
        }
        File outputDirectory = new File(args[0]);
        if (!outputDirectory.exists() && !outputDirectory.mkdirs()) {
            throw new IllegalStateException(
                "cannot create output directory " + outputDirectory
            );
        }

        FunctionManager manager = currentProgram.getFunctionManager();
        Set<String> exportedAddresses = new HashSet<>();
        for (Function function : manager.getFunctions(true)) {
            String address = addressKey(function.getEntryPoint());
            if (address != null) {
                exportedAddresses.add(address);
            }
        }

        int functionCount = 0;
        int callCount = 0;
        try (
            PrintWriter program = new PrintWriter(new File(outputDirectory, "program.csv"));
            PrintWriter functions = new PrintWriter(new File(outputDirectory, "funcs.csv"));
            PrintWriter calls = new PrintWriter(new File(outputDirectory, "calls.csv"))
        ) {
            program.println(
                "program_name,language_id,compiler_spec_id,image_base,executable_sha256"
            );
            program.println(
                csv(currentProgram.getName()) + "," +
                csv(currentProgram.getLanguageID().toString()) + "," +
                csv(currentProgram.getCompilerSpec().getCompilerSpecID().getIdAsString()) + "," +
                addressKey(currentProgram.getImageBase()) + "," +
                currentProgram.getExecutableSHA256()
            );
            functions.println("addr,name,size,is_thunk,is_external");
            calls.println("src,dst");
            for (Function function : manager.getFunctions(true)) {
                String source = addressKey(function.getEntryPoint());
                if (source == null) {
                    continue;
                }
                functions.println(
                    source + "," + csv(function.getName()) + "," +
                    function.getBody().getNumAddresses() + "," +
                    function.isThunk() + "," + function.isExternal()
                );
                functionCount++;

                Set<String> destinations = new TreeSet<>();
                for (Function called : function.getCalledFunctions(monitor)) {
                    String destination = addressKey(called.getEntryPoint());
                    if (destination != null && exportedAddresses.contains(destination)) {
                        destinations.add(destination);
                    }
                }
                for (String destination : destinations) {
                    calls.println(source + "," + destination);
                    callCount++;
                }
            }
        }
        println(
            "V36MFD_EXPORT_GRAPH functions=" + functionCount +
            " calls=" + callCount + " directory=" + outputDirectory
        );
    }
}
