package io.github.yashringe.reachability;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.noClasses;
import static com.tngtech.archunit.library.Architectures.layeredArchitecture;
import static com.tngtech.archunit.library.dependencies.SlicesRuleDefinition.slices;

/** The dependency rules of the hexagonal architecture, checked on every build. */
class ArchitectureTest {

    static final JavaClasses CLASSES = new ClassFileImporter()
            .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
            .importPackages("io.github.yashringe.reachability");

    @Test
    void layersOnlyDependInwards() {
        layeredArchitecture().consideringOnlyDependenciesInLayers()
                .layer("Domain").definedBy("..domain..")
                .layer("Application").definedBy("..application..")
                .layer("Adapters").definedBy("..adapter..")
                .layer("Config").definedBy("..config..")
                .whereLayer("Config").mayOnlyBeAccessedByLayers("Adapters")
                .whereLayer("Adapters").mayOnlyBeAccessedByLayers("Config")
                .whereLayer("Application").mayOnlyBeAccessedByLayers("Adapters", "Config")
                .whereLayer("Domain").mayOnlyBeAccessedByLayers("Application", "Adapters", "Config")
                .check(CLASSES);
    }

    @Test
    void theCoreUsesNoLibraries() {
        noClasses().that().resideInAnyPackage("..domain..", "..application..")
                .should().dependOnClassesThat().resideInAnyPackage("com.fasterxml..", "org.objectweb..", "java.net.http..")
                .check(CLASSES);
    }

    @Test
    void outboundAdaptersDoNotKnowTheEntryPoints() {
        noClasses().that().resideInAPackage("..adapter.out..")
                .should().dependOnClassesThat().resideInAnyPackage("..adapter.in..", "..config..")
                .check(CLASSES);
    }

    @Test
    void onlyTheCompositionRootCreatesAdapters() {
        noClasses().that().resideInAPackage("..adapter.in..")
                .should().dependOnClassesThat().resideInAPackage("..adapter.out..")
                .check(CLASSES);
    }

    @Test
    void noCycles() {
        slices().matching("io.github.yashringe.reachability.(**)").should().beFreeOfCycles().check(CLASSES);
    }
}
