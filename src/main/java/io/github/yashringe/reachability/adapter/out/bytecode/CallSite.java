package io.github.yashringe.reachability.adapter.out.bytecode;

/** Something in a method body that can run other code. */
record CallSite(Kind kind, String owner, String name, String descriptor) {

    enum Kind {
        /** invokestatic: resolved up the superclass chain. */
        STATIC,
        /** invokespecial: constructors, private methods and super calls. */
        SPECIAL,
        /** invokevirtual and invokeinterface: every override in a subtype is a possible target. */
        VIRTUAL,
        /** new: runs static initialisers; callbacks from the JDK become possible. */
        NEW,
        /** getstatic and putstatic: run the owner's static initialiser. */
        STATIC_FIELD
    }
}
