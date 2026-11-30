package io.github.yashringe.reachability.adapter.out.bytecode;

import io.github.yashringe.reachability.adapter.out.bytecode.CallSite.Kind;
import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ConstantDynamic;
import org.objectweb.asm.Handle;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Reads the call sites of every method of one class. */
final class CallSiteReader {

    private CallSiteReader() {
    }

    /** Method key (name + descriptor) → call sites in that method's body. */
    static Map<String, List<CallSite>> read(byte[] bytes, Interner interner) {
        Map<String, List<CallSite>> result = new HashMap<>();
        new ClassReader(bytes).accept(new ClassVisitor(Opcodes.ASM9) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor, String signature,
                                             String[] exceptions) {
                List<CallSite> sites = new ArrayList<>();
                result.put(interner.intern(ClassInfo.key(name, descriptor)), sites);
                return new Sites(sites, interner);
            }
        }, ClassReader.SKIP_DEBUG | ClassReader.SKIP_FRAMES);
        return result;
    }

    private static final class Sites extends MethodVisitor {

        private final List<CallSite> sites;
        private final Interner interner;

        Sites(List<CallSite> sites, Interner interner) {
            super(Opcodes.ASM9);
            this.sites = sites;
            this.interner = interner;
        }

        @Override
        public void visitMethodInsn(int opcode, String owner, String name, String descriptor, boolean isInterface) {
            Kind kind = switch (opcode) {
                case Opcodes.INVOKESTATIC -> Kind.STATIC;
                case Opcodes.INVOKESPECIAL -> Kind.SPECIAL;
                default -> Kind.VIRTUAL; // INVOKEVIRTUAL, INVOKEINTERFACE
            };
            add(kind, owner, name, descriptor);
        }

        @Override
        public void visitTypeInsn(int opcode, String type) {
            if (opcode == Opcodes.NEW) {
                add(Kind.NEW, type, "", "");
            }
        }

        @Override
        public void visitFieldInsn(int opcode, String owner, String name, String descriptor) {
            if (opcode == Opcodes.GETSTATIC || opcode == Opcodes.PUTSTATIC) {
                add(Kind.STATIC_FIELD, owner, "", "");
            }
        }

        @Override
        public void visitInvokeDynamicInsn(String name, String descriptor, Handle bootstrap, Object... arguments) {
            // Lambdas and method references: the implementation method is a bootstrap argument.
            // Linking it directly over-approximates (the lambda might never run), which is the safe side.
            handle(bootstrap);
            for (Object argument : arguments) {
                constant(argument);
            }
        }

        @Override
        public void visitLdcInsn(Object value) {
            constant(value);
        }

        private void constant(Object value) {
            if (value instanceof Handle h) {
                handle(h);
            } else if (value instanceof ConstantDynamic condy) {
                handle(condy.getBootstrapMethod());
                for (int i = 0; i < condy.getBootstrapMethodArgumentCount(); i++) {
                    constant(condy.getBootstrapMethodArgument(i));
                }
            }
        }

        private void handle(Handle h) {
            switch (h.getTag()) {
                case Opcodes.H_INVOKESTATIC -> add(Kind.STATIC, h.getOwner(), h.getName(), h.getDesc());
                case Opcodes.H_INVOKESPECIAL -> add(Kind.SPECIAL, h.getOwner(), h.getName(), h.getDesc());
                case Opcodes.H_NEWINVOKESPECIAL -> {
                    add(Kind.NEW, h.getOwner(), "", "");
                    add(Kind.SPECIAL, h.getOwner(), h.getName(), h.getDesc());
                }
                case Opcodes.H_INVOKEVIRTUAL, Opcodes.H_INVOKEINTERFACE ->
                        add(Kind.VIRTUAL, h.getOwner(), h.getName(), h.getDesc());
                case Opcodes.H_GETSTATIC, Opcodes.H_PUTSTATIC -> add(Kind.STATIC_FIELD, h.getOwner(), "", "");
                default -> {
                    // instance field handles run no code
                }
            }
        }

        private void add(Kind kind, String owner, String name, String descriptor) {
            if (owner.startsWith("[")) {
                return; // array methods such as clone() are implemented by the JVM
            }
            sites.add(new CallSite(kind, interner.intern(owner), interner.intern(name), interner.intern(descriptor)));
        }
    }
}
