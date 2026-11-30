package io.github.yashringe.reachability.adapter.out.bytecode;

import org.objectweb.asm.Opcodes;

import java.util.List;
import java.util.Map;

/**
 * Header of one class: hierarchy and declared methods (key: name + descriptor → access flags).
 *
 * @param dependency index of the dependency the class belongs to, or -1 for application code
 */
record ClassInfo(String name, String superName, List<String> interfaces, int access,
                 Map<String, Integer> methods, int dependency, ClassFiles.Location location) {

    boolean isApplication() {
        return dependency < 0;
    }

    boolean isConcrete() {
        return (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_INTERFACE)) == 0;
    }

    static String key(String name, String descriptor) {
        return name + descriptor;
    }
}
