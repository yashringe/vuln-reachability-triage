package io.github.yashringe.reachability.adapter.out.bytecode;

import io.github.yashringe.reachability.domain.model.MethodRef;
import io.github.yashringe.reachability.domain.service.CallGraph;
import org.objectweb.asm.Opcodes;

import java.io.IOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Call graph by class hierarchy analysis (CHA): a virtual call may go to every override in any
 * subtype of the declared receiver type. Method bodies are only read when a method is visited.
 * <p>
 * Deliberate over-approximations, all in the safe direction (more paths, never fewer):
 * lambdas link straight to their implementation; instantiating a class that extends a JDK type
 * makes its overriding methods reachable (the JDK may call them back: {@code Thread.run},
 * {@code Comparator.compare}); {@code toString}, {@code equals} and {@code hashCode} of
 * instantiated classes are reachable.
 * <p>
 * Not covered: reflection, {@code ServiceLoader}, code generated at run time, and framework
 * entry points that are not called from application code.
 * <p>
 * Calls to classes that are neither in the analysed code nor in the JDK are recorded as
 * {@linkplain #unresolvedTypes() unresolved}: if a dependency jar is missing, they may lead into it.
 */
final class ChaCallGraph implements CallGraph {

    private static final Set<String> OBJECT_CALLBACKS = Set.of(
            "toString()Ljava/lang/String;", "hashCode()I", "equals(Ljava/lang/Object;)Z");
    private static final int PARSED_CLASS_CACHE = 4096;

    private final Map<String, ClassInfo> classes;
    private final Map<String, List<String>> directSubtypes;
    private final ZipFiles zips;
    private final Interner interner;
    private final AtomicInteger unreadable;
    private final Map<String, List<MethodRef>> virtualTargets = new HashMap<>();
    private final Map<String, List<MethodRef>> instantiationTargets = new HashMap<>();
    private final Set<String> checkedTypes = new HashSet<>();
    private final Set<String> unresolved = new TreeSet<>();
    private final Map<String, Map<String, List<CallSite>>> parsed = new LinkedHashMap<>(256, 0.75f, true) {
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Map<String, List<CallSite>>> eldest) {
            return size() > PARSED_CLASS_CACHE;
        }
    };

    ChaCallGraph(Map<String, ClassInfo> classes, ZipFiles zips, Interner interner, AtomicInteger unreadable) {
        this.classes = classes;
        this.zips = zips;
        this.interner = interner;
        this.unreadable = unreadable;
        Map<String, List<String>> subtypes = new HashMap<>();
        for (ClassInfo c : classes.values()) {
            if (c.superName() != null) {
                subtypes.computeIfAbsent(c.superName(), k -> new ArrayList<>()).add(c.name());
            }
            for (String i : c.interfaces()) {
                subtypes.computeIfAbsent(i, k -> new ArrayList<>()).add(c.name());
            }
        }
        subtypes.values().forEach(list -> list.sort(Comparator.naturalOrder()));
        this.directSubtypes = subtypes;
    }

    @Override
    public Collection<MethodRef> entryPoints() {
        List<MethodRef> entries = new ArrayList<>();
        classes.values().stream()
                .filter(ClassInfo::isApplication)
                .sorted(Comparator.comparing(ClassInfo::name))
                .forEach(c -> c.methods().entrySet().stream()
                        .filter(m -> hasBody(m.getValue()))
                        .map(Map.Entry::getKey)
                        .sorted()
                        .forEach(key -> entries.add(ref(c.name(), key))));
        return entries;
    }

    @Override
    public synchronized Collection<MethodRef> callees(MethodRef method) {
        ClassInfo owner = classes.get(method.owner());
        if (owner == null) {
            return List.of();
        }
        List<CallSite> sites = callSites(owner).getOrDefault(ClassInfo.key(method.name(), method.descriptor()), List.of());
        Set<MethodRef> out = new LinkedHashSet<>();
        for (CallSite site : sites) {
            checkKnown(site.owner());
            switch (site.kind()) {
                case STATIC -> {
                    Resolved r = resolveUp(site.owner(), site.name(), site.descriptor());
                    if (r != null && hasBody(r.access())) {
                        out.add(r.ref());
                    }
                    staticInitialisers(r == null ? site.owner() : r.ref().owner(), out);
                }
                case SPECIAL -> {
                    Resolved r = "<init>".equals(site.name())
                            ? declared(site.owner(), site.name(), site.descriptor())
                            : resolveUp(site.owner(), site.name(), site.descriptor());
                    if (r != null && hasBody(r.access())) {
                        out.add(r.ref());
                    }
                }
                case VIRTUAL -> out.addAll(virtualTargets(site.owner(), site.name(), site.descriptor()));
                case NEW -> {
                    staticInitialisers(site.owner(), out);
                    out.addAll(instantiationTargets(site.owner()));
                }
                case STATIC_FIELD -> staticInitialisers(site.owner(), out);
            }
        }
        out.remove(method);
        return List.copyOf(out);
    }

    // ------------------------------------------------------------------ resolution

    private record Resolved(MethodRef ref, int access) {
    }

    private Resolved declared(String className, String name, String descriptor) {
        ClassInfo c = classes.get(className);
        if (c == null) {
            checkKnown(className);
            return null;
        }
        String key = ClassInfo.key(name, descriptor);
        Integer access = c.methods().get(key);
        return access == null ? null : new Resolved(ref(c.name(), key), access);
    }

    /** JVM method resolution: superclass chain first, then default methods of superinterfaces. */
    private Resolved resolveUp(String className, String name, String descriptor) {
        String key = ClassInfo.key(name, descriptor);
        List<String> interfaces = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        String current = className;
        while (current != null && seen.add(current)) {
            ClassInfo c = classes.get(current);
            if (c == null) {
                checkKnown(current); // the method may be inherited from it
                break;
            }
            Integer access = c.methods().get(key);
            if (access != null) {
                return new Resolved(ref(c.name(), key), access);
            }
            interfaces.addAll(c.interfaces());
            current = c.superName();
        }
        Deque<String> queue = new ArrayDeque<>(interfaces);
        while (!queue.isEmpty()) {
            String i = queue.poll();
            if (!seen.add(i)) {
                continue;
            }
            ClassInfo c = classes.get(i);
            if (c == null) {
                checkKnown(i); // it may have a default method
                continue;
            }
            Integer access = c.methods().get(key);
            if (access != null && (access & Opcodes.ACC_ABSTRACT) == 0 && (access & Opcodes.ACC_STATIC) == 0) {
                return new Resolved(ref(c.name(), key), access);
            }
            queue.addAll(c.interfaces());
        }
        return null;
    }

    private List<MethodRef> virtualTargets(String owner, String name, String descriptor) {
        String cacheKey = owner + '.' + name + descriptor;
        List<MethodRef> cached = virtualTargets.get(cacheKey);
        if (cached != null) {
            return cached;
        }
        Set<MethodRef> targets = new LinkedHashSet<>();
        for (String type : selfAndSubtypes(owner)) {
            ClassInfo c = classes.get(type);
            if (c != null && c.isConcrete()) {
                Resolved r = resolveUp(type, name, descriptor);
                if (r != null && hasBody(r.access()) && (r.access() & Opcodes.ACC_STATIC) == 0) {
                    targets.add(r.ref());
                }
            }
        }
        List<MethodRef> result = List.copyOf(targets);
        virtualTargets.put(cacheKey, result);
        return result;
    }

    private List<String> selfAndSubtypes(String type) {
        List<String> result = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        Deque<String> queue = new ArrayDeque<>();
        queue.add(type);
        seen.add(type);
        while (!queue.isEmpty()) {
            String current = queue.poll();
            result.add(current);
            for (String sub : directSubtypes.getOrDefault(current, List.of())) {
                if (seen.add(sub)) {
                    queue.add(sub);
                }
            }
        }
        return result;
    }

    /** Methods the JDK may call on a new instance of {@code className}. */
    private List<MethodRef> instantiationTargets(String className) {
        List<MethodRef> cached = instantiationTargets.get(className);
        if (cached != null) {
            return cached;
        }
        ClassInfo start = classes.get(className);
        if (start == null) {
            return List.of();
        }
        boolean extendsJdkType = false;
        Map<String, Resolved> methods = new LinkedHashMap<>();
        Set<String> seen = new HashSet<>();
        Deque<String> types = new ArrayDeque<>();
        types.add(className);
        while (!types.isEmpty()) {
            String type = types.poll();
            if (!seen.add(type)) {
                continue;
            }
            ClassInfo c = classes.get(type);
            if (c == null) {
                extendsJdkType |= !"java/lang/Object".equals(type);
                checkKnown(type);
                continue;
            }
            for (Map.Entry<String, Integer> m : c.methods().entrySet()) {
                int access = m.getValue();
                boolean callable = hasBody(access) && (access & (Opcodes.ACC_STATIC | Opcodes.ACC_PRIVATE)) == 0
                        && !m.getKey().startsWith("<");
                if (callable) {
                    methods.putIfAbsent(m.getKey(), new Resolved(ref(c.name(), m.getKey()), access));
                }
            }
            if (c.superName() != null) {
                types.add(c.superName());
            }
            types.addAll(c.interfaces());
        }
        List<MethodRef> result = new ArrayList<>();
        for (Map.Entry<String, Resolved> m : methods.entrySet()) {
            if (extendsJdkType || OBJECT_CALLBACKS.contains(m.getKey())) {
                result.add(m.getValue().ref());
            }
        }
        List<MethodRef> copy = List.copyOf(result);
        instantiationTargets.put(className, copy);
        return copy;
    }

    private void staticInitialisers(String className, Set<MethodRef> out) {
        String current = className;
        Set<String> seen = new HashSet<>();
        while (current != null && seen.add(current)) {
            ClassInfo c = classes.get(current);
            if (c == null) {
                checkKnown(current);
                return;
            }
            if (c.methods().containsKey("<clinit>()V")) {
                out.add(ref(c.name(), "<clinit>()V"));
            }
            current = c.superName();
        }
    }

    // ------------------------------------------------------------------ unresolved types

    /**
     * Classes that visited code uses but that are neither in the analysed code nor in the JDK,
     * with dots, sorted. Complete once the exploration has finished.
     */
    synchronized Set<String> unresolvedTypes() {
        Set<String> names = new TreeSet<>();
        unresolved.forEach(type -> names.add(type.replace('/', '.')));
        return java.util.Collections.unmodifiableSet(names);
    }

    private void checkKnown(String type) {
        if (checkedTypes.add(type) && !classes.containsKey(type) && !JdkTypes.isJdk(type)) {
            unresolved.add(type);
        }
    }

    // ------------------------------------------------------------------ helpers

    private Map<String, List<CallSite>> callSites(ClassInfo c) {
        Map<String, List<CallSite>> sites = parsed.get(c.name());
        if (sites != null) {
            return sites;
        }
        try {
            sites = CallSiteReader.read(ClassFiles.read(c.location(), zips), interner);
        } catch (IOException | RuntimeException e) {
            unreadable.incrementAndGet(); // the result is marked incomplete
            sites = Map.of();
        }
        parsed.put(c.name(), sites);
        return sites;
    }

    private static boolean hasBody(int access) {
        return (access & (Opcodes.ACC_ABSTRACT | Opcodes.ACC_NATIVE)) == 0;
    }

    private MethodRef ref(String owner, String key) {
        int paren = key.indexOf('(');
        return new MethodRef(owner, interner.intern(key.substring(0, paren)), interner.intern(key.substring(paren)));
    }
}
