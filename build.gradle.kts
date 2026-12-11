// Сборка PassVault: ./gradlew build  — компиляция, тесты JUnit 5, jar
//                   ./gradlew run    — запуск приложения
//                   ./gradlew javadoc — документация в build/docs/javadoc

plugins {
    application
    id("org.openjfx.javafxplugin") version "0.1.0"
    id("com.passvault.installer")
}

group = "ru.sut"
version = "2.0.0"

repositories {
    mavenCentral()
}

val log4jVersion = "2.25.3"

dependencies {
implementation("org.apache.logging.log4j:log4j-api:$log4jVersion")
implementation("org.apache.logging.log4j:log4j-core:$log4jVersion")

// Нативные модули JavaFX для Windows (чтобы PassVault.exe запускался на Windows)
val jfxWinVersion = "21.0.8"
implementation("org.openjfx:javafx-controls:$jfxWinVersion:win")
implementation("org.openjfx:javafx-fxml:$jfxWinVersion:win")
implementation("org.openjfx:javafx-graphics:$jfxWinVersion:win")
implementation("org.openjfx:javafx-base:$jfxWinVersion:win")

testImplementation("org.junit.jupiter:junit-jupiter:5.10.0")
testRuntimeOnly("org.junit.platform:junit-platform-launcher")}

javafx {
    version = "21.0.8"
    modules("javafx.controls", "javafx.fxml")
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

application {
    mainClass = "ru.sut.passvault.Launcher"
}

tasks.withType<JavaCompile> {
    options.encoding = "UTF-8"
    options.release = 17
    options.compilerArgs.add("-Xlint:unchecked")
}

tasks.test {
    useJUnitPlatform()
    systemProperty("file.encoding", "UTF-8")
    systemProperty("passvault.logdir", layout.buildDirectory.dir("test-logs").get().asFile.path)
    testLogging {
        events("passed", "skipped", "failed")
    }
}

// Исполняемый jar со всеми зависимостями: java -jar build/libs/PassVault-2.0.0.jar
tasks.jar {
    manifest {
        attributes(
            "Main-Class" to "ru.sut.passvault.Launcher",
            "Implementation-Title" to "PassVault",
            "Implementation-Version" to project.version,
            "Enable-Native-Access" to "ALL-UNNAMED"
        )
    }
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(configurations.runtimeClasspath.map { cp -> cp.map { if (it.isDirectory) it else zipTree(it) } })
    exclude("META-INF/*.SF", "META-INF/*.DSA", "META-INF/*.RSA", "module-info.class")
}

tasks.javadoc {
    val opts = options as StandardJavadocDocletOptions
    opts.encoding = "UTF-8"
    opts.charSet = "UTF-8"
    opts.docEncoding = "UTF-8"
    opts.memberLevel = JavadocMemberLevel.PRIVATE
    opts.windowTitle = "PassVault ${project.version} API"
    opts.docTitle = "PassVault — менеджер паролей. Документация API"
    opts.locale = "ru"
    opts.addStringOption("Xdoclint:all", "-quiet")
}
