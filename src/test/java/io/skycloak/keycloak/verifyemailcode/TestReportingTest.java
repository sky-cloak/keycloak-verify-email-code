package io.skycloak.keycloak.verifyemailcode;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.xpath.XPathFactory;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.w3c.dom.Document;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Checks that test runs name each test and its result. The integration script needs a real Keycloak,
 * so its reporting functions and calls are run here in bash on their own.
 */
final class TestReportingTest {

    private static final Path SCRIPT = Path.of("ci/verify-email-code-test.sh");

    @TempDir
    Path temp;

    @Test
    void passingRunNamesEveryIntegrationTestAndSummarizesIt() throws Exception {
        List<String> names = declaredTests();
        List<String> expected = new ArrayList<>();
        for (int i = 0; i < names.size(); i++) {
            expected.add("");
            expected.add("=== TEST " + (i + 1) + "/" + names.size() + ": " + names.get(i) + " ===");
            expected.add("PASS: " + names.get(i));
        }
        expected.add("");
        expected.add("=== SUMMARY (Keycloak 1.2.3) ===");
        names.forEach(name -> expected.add("PASS: " + name));
        expected.add(">> ALL " + names.size() + " VERIFY-EMAIL-CODE INTEGRATION TESTS PASSED on Keycloak 1.2.3");

        Run run = bash(String.join("\n", reportingCalls()));

        assertEquals(0, run.status(), run.output());
        assertEquals(expected, run.output().lines().toList());
    }

    @Test
    void failingTestIsNamedAndSummarizedBeforeDiagnostics() throws Exception {
        List<String> names = declaredTests();
        List<String> calls = reportingCalls();
        int third = calls.indexOf("begin_test \"" + names.get(2) + "\"");

        Run run = bash(String.join("\n", calls.subList(0, third + 1)) + "\nfail 'broken'");

        List<String> expected = new ArrayList<>(List.of(
                "   FAIL: broken",
                "FAIL: " + names.get(2),
                "",
                "=== SUMMARY (Keycloak 1.2.3) ===",
                "PASS: " + names.get(0),
                "PASS: " + names.get(1),
                "FAIL: " + names.get(2)));
        names.subList(3, names.size()).forEach(name -> expected.add("NOT RUN: " + name));
        expected.add("diagnostics");
        List<String> lines = run.output().lines().toList();
        assertEquals(1, run.status(), run.output());
        assertEquals(expected, lines.subList(lines.indexOf("   FAIL: broken"), lines.size()));
    }

    @Test
    void failureBeforeTheFirstTestReportsEveryTestAsNotRun() throws Exception {
        List<String> names = declaredTests();

        Run run = bash("exit 7");

        List<String> expected = new ArrayList<>(List.of("", "=== SUMMARY (Keycloak 1.2.3) ==="));
        names.forEach(name -> expected.add("NOT RUN: " + name));
        expected.add("diagnostics");
        assertEquals(7, run.status(), run.output());
        assertEquals(expected, run.output().lines().toList());
    }

    @Test
    void everyDeclaredIntegrationTestIsStartedAndPassedInOrder() throws Exception {
        List<String> expected = new ArrayList<>();
        for (String name : declaredTests()) {
            expected.add("begin_test \"" + name + "\"");
            expected.add("pass_test");
        }

        List<String> calls = reportingCalls().stream()
                .filter(line -> line.startsWith("begin_test ") || line.equals("pass_test"))
                .toList();

        assertEquals(expected, calls);
    }

    @Test
    void unitTestLogNamesEachTestClassAndMethod() throws Exception {
        Document pom = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(Path.of("pom.xml").toFile());
        String surefire = "/project/build/plugins/plugin[artifactId='maven-surefire-plugin']";

        assertEquals("maven-surefire-junit5-tree-reporter",
                xpath(pom, surefire + "/dependencies/dependency/artifactId"));
        assertEquals("org.apache.maven.plugin.surefire.extensions.junit5.JUnit5StatelessTestsetInfoTreeReporter",
                xpath(pom, surefire + "/configuration/statelessTestsetInfoReporter/@implementation"));
        assertEquals("plain", xpath(pom, surefire + "/configuration/reportFormat"));
        assertEquals("true", xpath(pom, surefire + "/configuration/consoleOutputReporter/disable"));
    }

    private static String xpath(Document document, String expression) throws Exception {
        return XPathFactory.newInstance().newXPath().evaluate(expression, document);
    }

    private List<String> declaredTests() throws Exception {
        Run run = bash("trap - EXIT\nprintf '%s\\n' \"${ALL_TESTS[@]}\"");
        assertEquals(0, run.status(), run.output());
        List<String> names = run.output().lines().toList();
        assertTrue(names.size() > 3, run.output());
        return names;
    }

    /** The script's own begin, pass and final summary lines, in the order it runs them. */
    private static List<String> reportingCalls() throws IOException {
        List<String> calls = Files.readAllLines(SCRIPT).stream()
                .filter(line -> line.matches("begin_test \".*\"|pass_test|print_summary|echo \">> ALL .*\""))
                .toList();
        assertFalse(calls.isEmpty(), "no reporting calls in " + SCRIPT);
        return calls;
    }

    /** Runs commands after the script's reporting functions and exit trap, with Docker stubbed out. */
    private Run bash(String commands) throws Exception {
        String script = Files.readString(SCRIPT);
        Path work = Files.createTempDirectory(temp, "work");
        String harness = String.join("\n",
                "set -euo pipefail",
                "KC_VERSION=1.2.3 KC_NAME=kc MAIL_NAME=mail NET_NAME=net",
                "WORK='" + work + "'",
                "docker() { :; }",
                "diagnostics() { echo diagnostics; }",
                section(script, "^ALL_TESTS=\\(.*?^trap cleanup EXIT$"),
                section(script, "^begin_test\\(\\) \\{.*?^fail\\(\\) \\{[^\\n]*$"),
                commands);
        Path file = Files.writeString(Files.createTempFile(temp, "harness", ".sh"), harness);
        Path output = Files.createTempFile(temp, "output", ".log");

        Process process = new ProcessBuilder("bash", file.toString())
                .redirectErrorStream(true)
                .redirectOutput(output.toFile())
                .start();

        assertTrue(process.waitFor(30, TimeUnit.SECONDS), "bash did not finish");
        return new Run(process.exitValue(), Files.readString(output, StandardCharsets.UTF_8));
    }

    private static String section(String script, String regex) {
        Matcher matcher = Pattern.compile(regex, Pattern.MULTILINE | Pattern.DOTALL).matcher(script);
        assertTrue(matcher.find(), "not found in " + SCRIPT + ": " + regex);
        return matcher.group();
    }

    private record Run(int status, String output) {
    }
}
