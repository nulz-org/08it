// Report Ghidra references to selected addresses and their owning functions.
//
// Usage:
//   -postScript FindReferences.java <addr_hex> [<addr_hex> ...]
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.ReferenceManager;

public class FindReferences extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length == 0) {
            printerr(
                "Usage: FindReferences.java <addr_hex> [<addr_hex> ...]"
            );
            return;
        }

        ReferenceManager references = currentProgram.getReferenceManager();
        for (String arg : args) {
            Address target;
            try {
                target = currentProgram.getAddressFactory()
                    .getDefaultAddressSpace()
                    .getAddress(Long.parseLong(arg, 16));
            } catch (RuntimeException error) {
                printerr("V36_REFS invalid address " + arg);
                continue;
            }

            Function direct = getFunctionContaining(target);
            String directOwner = direct == null
                ? "none"
                : direct.getEntryPoint() + " " + direct.getName();
            println("V36_REFS target=" + target + " containing=" + directOwner);

            ReferenceIterator iterator = references.getReferencesTo(target);
            int count = 0;
            while (iterator.hasNext()) {
                Reference reference = iterator.next();
                Address source = reference.getFromAddress();
                Function function = getFunctionContaining(source);
                String owner = function == null
                    ? "none"
                    : function.getEntryPoint() + " " + function.getName();
                println(
                    "V36_REFS from=" + source
                    + " type=" + reference.getReferenceType()
                    + " function=" + owner
                );
                count++;
            }
            println("V36_REFS count=" + count);
        }
    }
}
