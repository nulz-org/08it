// Define verified function entries that are reached only through literal-pool
// pointers. Ghidra does not create these functions automatically because the
// SH-4 call instruction targets a register rather than an address.
//
// Usage:
//   -postScript SeedFunctions.java <addr_hex> [<addr_hex> ...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Listing;

public class SeedFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr("Usage: SeedFunctions.java <addr_hex> [<addr_hex> ...]");
            return;
        }

        FunctionManager functions = currentProgram.getFunctionManager();
        Listing listing = currentProgram.getListing();
        int created = 0;
        int existing = 0;
        int failed = 0;

        for (String arg : args) {
            Address entry;
            try {
                entry = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace()
                    .getAddress(Long.parseLong(arg, 16));
            } catch (RuntimeException error) {
                printerr("V36_SEED invalid address " + arg);
                failed++;
                continue;
            }

            Function exact = functions.getFunctionAt(entry);
            if (exact != null) {
                println("V36_SEED existing " + entry + " " + exact.getName());
                existing++;
                continue;
            }

            Function containing = functions.getFunctionContaining(entry);
            if (containing != null) {
                printerr(
                    "V36_SEED covered " + entry + " by "
                    + containing.getEntryPoint() + " " + containing.getName()
                );
                failed++;
                continue;
            }

            int transaction = currentProgram.startTransaction("seed function");
            boolean commit = false;
            try {
                Instruction instruction = listing.getInstructionAt(entry);
                if (instruction == null && !disassemble(entry)) {
                    printerr("V36_SEED cannot disassemble " + entry);
                } else {
                    Function function = createFunction(entry, null);
                    commit = function != null;
                }
            } finally {
                currentProgram.endTransaction(transaction, commit);
            }

            if (commit) {
                println("V36_SEED created " + entry);
                created++;
            } else {
                printerr("V36_SEED failed " + entry);
                failed++;
            }
        }

        println(
            "V36_SEED summary created=" + created
            + " existing=" + existing + " failed=" + failed
        );
    }
}
