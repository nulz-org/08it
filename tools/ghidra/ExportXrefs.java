// Export direct data references and SH-4 literal-pool pointer candidates for
// the reproducible Memgraph projection.
//
// Usage:
//   tools/ghidra/headless-analyze.sh <project-dir> <project-name> \
//     -process <program> -noanalysis -scriptPath tools/ghidra \
//     -postScript ExportXrefs.java <output-directory>
//
// Writes xrefs.csv with function, instruction site, target, reference kind,
// and optional literal-pool address. P records are structural pointer
// candidates only; the exporter does not assign semantics to their values.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.PrintWriter;
import java.util.Set;
import java.util.TreeSet;

public class ExportXrefs extends GhidraScript {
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

    private Address addressFor(long value) {
        AddressSpace space = currentProgram.getAddressFactory().getDefaultAddressSpace();
        try {
            return space.getAddress(value & 0xffffffffL);
        } catch (Exception error) {
            return null;
        }
    }

    private String directKind(RefType type) {
        if (type.isWrite()) {
            return "W";
        }
        if (type.isRead()) {
            return "R";
        }
        return "D";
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
        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        Set<String> rows = new TreeSet<>();

        for (Function function : manager.getFunctions(true)) {
            String functionAddress = addressKey(function.getEntryPoint());
            if (functionAddress == null) {
                continue;
            }
            for (Instruction instruction : listing.getInstructions(function.getBody(), true)) {
                String site = addressKey(instruction.getAddress());
                if (site == null) {
                    continue;
                }
                for (Reference reference : instruction.getReferencesFrom()) {
                    RefType type = reference.getReferenceType();
                    if (type.isCall() || type.isJump() || type.isFlow()) {
                        continue;
                    }
                    Address targetAddress = reference.getToAddress();
                    String target = addressKey(targetAddress);
                    if (target == null) {
                        continue;
                    }
                    rows.add(
                        functionAddress + "," + site + "," + target + "," +
                        directKind(type) + ","
                    );

                    if (!memory.contains(targetAddress)) {
                        continue;
                    }
                    try {
                        long candidate = memory.getInt(targetAddress) & 0xffffffffL;
                        Address candidateAddress = addressFor(candidate);
                        String candidateKey = addressKey(candidateAddress);
                        if (candidateKey != null && memory.contains(candidateAddress)) {
                            rows.add(
                                functionAddress + "," + site + "," + candidateKey +
                                ",P," + target
                            );
                        }
                    } catch (MemoryAccessException error) {
                        // Uninitialized and short memory blocks have no literal value.
                    }
                }
            }
        }

        try (PrintWriter output = new PrintWriter(new File(outputDirectory, "xrefs.csv"))) {
            output.println("func_addr,site_addr,target_addr,kind,via_addr");
            for (String row : rows) {
                output.println(row);
            }
        }
        println(
            "V36MFD_EXPORT_XREFS references=" + rows.size() +
            " directory=" + outputDirectory
        );
    }
}
