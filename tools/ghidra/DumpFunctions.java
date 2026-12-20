// Dump complete function listings and resolve file-backed literal-pool values.
//
// Usage:
//   -postScript DumpFunctions.java <out_dir> <addr_hex> [<addr_hex> ...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DumpFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            printerr(
                "Usage: DumpFunctions.java <out_dir> "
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

        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        int written = 0;

        for (int index = 1; index < args.length; index++) {
            Address entry;
            try {
                entry = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace()
                    .getAddress(Long.parseLong(args[index], 16));
            } catch (RuntimeException error) {
                printerr("V36_DUMP invalid address " + args[index]);
                continue;
            }

            Function function = getFunctionAt(entry);
            if (function == null) {
                printerr("V36_DUMP no function at " + entry);
                continue;
            }

            File path = new File(
                output,
                String.format(
                    "function_%08x.txt",
                    entry.getOffset() & 0xffffffffL
                )
            );
            try (PrintWriter writer = new PrintWriter(new FileWriter(path))) {
                writer.println(
                    "// " + function.getName() + " @ " + entry
                    + " size=" + function.getBody().getNumAddresses()
                );
                AddressSetView body = function.getBody();
                InstructionIterator instructions = listing.getInstructions(body, true);
                while (instructions.hasNext()) {
                    Instruction instruction = instructions.next();
                    StringBuilder line = new StringBuilder();
                    line.append("   ")
                        .append(instruction.getAddress())
                        .append("  ")
                        .append(instruction);
                    for (Reference reference : instruction.getReferencesFrom()) {
                        Address target = reference.getToAddress();
                        if (target == null || !target.isMemoryAddress()) {
                            continue;
                        }
                        line.append(" ; -> ").append(target);
                        if (memory.contains(target)) {
                            try {
                                long value = memory.getInt(target) & 0xffffffffL;
                                line.append(String.format(" [=%08x]", value));
                            } catch (RuntimeException error) {
                                line.append(" [unreadable]");
                            }
                        }
                    }
                    writer.println(line);
                }
            }
            written++;
        }

        println("V36_DUMP wrote=" + written + " dir=" + output);
    }
}
