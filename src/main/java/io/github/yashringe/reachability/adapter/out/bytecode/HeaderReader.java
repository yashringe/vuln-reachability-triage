package io.github.yashringe.reachability.adapter.out.bytecode;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Reads a class header and its method declarations, skipping all code. */
final class HeaderReader {

    private HeaderReader() {
    }

    static ClassInfo read(byte[] bytes, int dependency, ClassFiles.Location location, Interner interner) {
        ClassReader reader = new ClassReader(bytes);
        Collector collector = new Collector(interner);
        reader.accept(collector, ClassReader.SKIP_CODE | ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return new ClassInfo(collector.name, collector.superName, collector.interfaces, collector.access,
                Map.copyOf(collector.methods), dependency, location);
    }

    private static final class Collector extends ClassVisitor {

        private final Interner interner;
        private final Map<String, Integer> methods = new LinkedHashMap<>();
        private String name;
        private String superName;
        private List<String> interfaces = List.of();
        private int access;

        Collector(Interner interner) {
            super(Opcodes.ASM9);
            this.interner = interner;
        }

        @Override
        public void visit(int version, int access, String name, String signature, String superName,
                          String[] interfaces) {
            this.name = interner.intern(name);
            this.superName = superName == null ? null : interner.intern(superName);
            this.interfaces = interfaces == null ? List.of()
                    : Arrays.stream(interfaces).map(interner::intern).toList();
            this.access = access;
        }

        @Override
        public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                         String[] exceptions) {
            methods.put(interner.intern(ClassInfo.key(name, descriptor)), access);
            return null;
        }
    }
}
