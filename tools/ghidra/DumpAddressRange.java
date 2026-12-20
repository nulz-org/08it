// Dump a bounded instruction range without requiring a function definition.
//
// This is useful for switch cases and callback fragments that Ghidra has
// disassembled but has not assigned to a function body.
//
// Usage:
//   -postScript DumpAddressRange.java <output_file> <start_hex> <end_hex>
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DumpAddressRange extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 3) {
            printerr(
                "Usage: DumpAddressRange.java <output_file> "
                + "<start_hex> <end_hex>"
            );
            return;
        }

        Address start = parseHexAddress(args[1]);
        Address end = parseHexAddress(args[2]);
        if (start.compareTo(end) > 0) {
            throw new IllegalArgumentException("start address exceeds end address");
        }

        File output = new File(args[0]);
        File parent = output.getParentFile();
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw new IllegalArgumentException(
                "cannot create output directory " + parent
            );
        }

        Listing listing = currentProgram.getListing();
        Memory memory = currentProgram.getMemory();
        Address cursor = start;
        int written = 0;

        try (PrintWriter writer = new PrintWriter(new FileWriter(output))) {
            writer.println("// instruction range " + start + ".." + end);
            while (cursor.compareTo(end) <= 0) {
                Instruction instruction = listing.getInstructionAt(cursor);
                if (instruction == null) {
                    disassemble(cursor);
                    instruction = listing.getInstructionAt(cursor);
                }
                if (instruction == null) {
                    writer.println("   " + cursor + "  <not disassembled>");
                    cursor = cursor.add(2);
                    continue;
                }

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
                written++;
                cursor = instruction.getMaxAddress().add(1);
            }
        }

        println(
            "V36_RANGE wrote=" + written + " file=" + output
            + " start=" + start + " end=" + end
        );
    }

    private Address parseHexAddress(String value) {
        return currentProgram.getAddressFactory()
            .getDefaultAddressSpace()
            .getAddress(Long.parseLong(value, 16));
    }
}
