// Verify that an inclusive APP interval is an unclaimed repeating-byte
// padding region. Every byte must match the requested hexadecimal pattern,
// and Ghidra must contain no instruction, defined data, function body, or
// inbound reference in the interval.
//
// Usage (headless):
//   -postScript AuditPaddingRegion.java <lo_hex> <hi_hex> [pattern_hex]
//@category V36MFD
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public class AuditPaddingRegion extends GhidraScript {

    static final int MAX_DETAILS = 20;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2 || args.length > 3) {
            throw new IllegalArgumentException(
                    "need: <lo_hex> <hi_hex> [pattern_hex]");
        }

        Address lo = toAddress(args[0]);
        Address hi = toAddress(args[1]);
        if (lo.compareTo(hi) > 0) {
            throw new IllegalArgumentException("range begins after it ends");
        }
        byte[] pattern = parsePattern(args.length == 3 ? args[2] : "ff");

        Memory memory = currentProgram.getMemory();
        Listing listing = currentProgram.getListing();
        AddressSet range = new AddressSet(lo, hi);
        List<String> details = new ArrayList<>();
        long byteCount = 0;
        long badBytes = 0;
        long references = 0;

        Address current = lo;
        while (current != null && current.compareTo(hi) <= 0) {
            int expected = pattern[(int) (byteCount % pattern.length)] & 0xff;
            int actual = memory.getByte(current) & 0xff;
            byteCount++;
            if (actual != expected) {
                badBytes++;
                addDetail(details, String.format(
                        Locale.ROOT,
                        "byte %s=%02x expected=%02x",
                        current,
                        actual,
                        expected));
            }
            ReferenceIterator refs = currentProgram.getReferenceManager()
                    .getReferencesTo(current);
            while (refs.hasNext()) {
                Reference ref = refs.next();
                references++;
                addDetail(details, "reference " + ref.getFromAddress()
                        + " -> " + current + " "
                        + ref.getReferenceType().getName());
            }
            current = current.next();
        }

        long instructions = 0;
        InstructionIterator instructionIterator =
                listing.getInstructions(range, true);
        while (instructionIterator.hasNext()) {
            Instruction instruction = instructionIterator.next();
            instructions++;
            addDetail(details, "instruction " + instruction.getAddress());
        }

        long definedData = 0;
        DataIterator dataIterator = listing.getDefinedData(range, true);
        while (dataIterator.hasNext()) {
            Data data = dataIterator.next();
            definedData++;
            addDetail(details, "defined-data " + data.getAddress()
                    + " length=" + data.getLength());
        }

        long functions = 0;
        FunctionIterator functionIterator =
                currentProgram.getFunctionManager().getFunctions(true);
        while (functionIterator.hasNext()) {
            Function function = functionIterator.next();
            if (!function.getBody().intersect(range).isEmpty()) {
                functions++;
                addDetail(details, "function " + function.getEntryPoint()
                        + " " + function.getName());
            }
        }

        Function before = getFunctionBefore(lo);
        Function after = getFunctionAfter(hi);
        boolean pass = badBytes == 0 && instructions == 0
                && definedData == 0 && functions == 0 && references == 0;
        println(String.format(
                Locale.ROOT,
                "V36_PADDING status=%s range=%s..%s bytes=%d pattern=%s"
                + " bad_bytes=%d instructions=%d data=%d functions=%d"
                + " references=%d",
                pass ? "PASS" : "FAIL",
                lo,
                hi,
                byteCount,
                bytesToHex(pattern),
                badBytes,
                instructions,
                definedData,
                functions,
                references));
        println("V36_PADDING before=" + describeFunction(before));
        println("V36_PADDING after=" + describeFunction(after));
        for (String detail : details) {
            println("V36_PADDING detail " + detail);
        }

        if (!pass) {
            throw new IllegalStateException("region is not unclaimed padding");
        }
    }

    Address toAddress(String text) {
        return currentProgram.getAddressFactory().getDefaultAddressSpace()
                .getAddress(Long.parseUnsignedLong(text, 16));
    }

    static byte[] parsePattern(String text) {
        String value = text.trim().replace("_", "");
        if (value.startsWith("0x") || value.startsWith("0X")) {
            value = value.substring(2);
        }
        if (value.isEmpty() || (value.length() & 1) != 0
                || !value.matches("[0-9A-Fa-f]+")) {
            throw new IllegalArgumentException(
                    "pattern must contain complete hexadecimal bytes");
        }
        byte[] result = new byte[value.length() / 2];
        for (int index = 0; index < result.length; index++) {
            result[index] = (byte) Integer.parseUnsignedInt(
                    value.substring(index * 2, index * 2 + 2), 16);
        }
        return result;
    }

    static String describeFunction(Function function) {
        if (function == null) {
            return "none";
        }
        return function.getEntryPoint() + ".."
                + function.getBody().getMaxAddress() + " "
                + function.getName();
    }

    static String bytesToHex(byte[] values) {
        StringBuilder result = new StringBuilder(values.length * 2);
        for (byte value : values) {
            result.append(String.format(
                    Locale.ROOT, "%02x", value & 0xff));
        }
        return result.toString();
    }

    static void addDetail(List<String> details, String detail) {
        if (details.size() < MAX_DETAILS) {
            details.add(detail);
        }
    }
}
