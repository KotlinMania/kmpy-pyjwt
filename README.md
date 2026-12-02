# kmpy-pyjwt

Kotlin Multiplatform transliteration of [jpadilla/pyjwt `v2.15.1`][upstream]. The unmodified Python sources and license are pinned under `tmp/pyjwt-2.15.1/`.

## Translated modules (9 modules)

Batch-generated via [scripts/regenerate-python.sh](scripts/regenerate-python.sh) using `python-kotlin-antlr translate-batch` (`io.github.kotlinmania.pythonantlr`):

- `jwt/exceptions.py` -> `io.github.kotlinmania.pyjwt` ([Exceptions.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/Exceptions.kt))
- `jwt/warnings.py` -> `io.github.kotlinmania.pyjwt` ([Warnings.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/Warnings.kt))
- `jwt/types.py` -> `io.github.kotlinmania.pyjwt` ([Types.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/Types.kt))
- `jwt/utils.py` -> `io.github.kotlinmania.pyjwt` ([Utils.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/Utils.kt))
- `jwt/jwk_set_cache.py` -> `io.github.kotlinmania.pyjwt` ([JwkSetCache.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/JwkSetCache.kt))
- `jwt/api_jwk.py` -> `io.github.kotlinmania.pyjwt` ([ApiJwk.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/ApiJwk.kt))
- `jwt/algorithms.py` -> `io.github.kotlinmania.pyjwt` ([Algorithms.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/Algorithms.kt))
- `jwt/api_jws.py` -> `io.github.kotlinmania.pyjwt` ([ApiJws.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/ApiJws.kt))
- `jwt/api_jwt.py` -> `io.github.kotlinmania.pyjwt` ([ApiJwt.kt](src/common/commonMain/kotlin/io/github/kotlinmania/pyjwt/ApiJwt.kt))

Tests in `src/common/commonTest` (56 tests total): [ExceptionsTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/ExceptionsTest.kt), [UtilsTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/UtilsTest.kt), [AlgorithmsTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/AlgorithmsTest.kt), [ApiJwkTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/ApiJwkTest.kt), [ApiJwsTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/ApiJwsTest.kt), and [ApiJwtTest.kt](src/common/commonTest/kotlin/io/github/kotlinmania/pyjwt/ApiJwtTest.kt), plus Swift Export smoke coverage in `SwiftTestHarnessTests` ([ExampleTests.swift](src/swift/swift-test-harness/Tests/SwiftTestHarnessTests/ExampleTests.swift)).

The emitted Kotlin is standalone KMP code using `kmpy-lang-bridge` (wired as a local Gradle composite from `../kmpy-lang-bridge`): no Python runtime or ANTLR dependency is required to consume it.

## Verification

```sh
./scripts/regenerate-python.sh --check
./gradlew test
./gradlew build
```

Verified locally: `./scripts/regenerate-python.sh --check` (0 drift), `ktlintCheck`, `detekt`, `detektMainAndroid`, `detektDeviceTestAndroid`, `./gradlew test` and `./gradlew build` (`allTests`: 56 passed across JVM, JS browser + Node, WasmJS browser + Node, WasmWasi Node, macosArm64, iosSimulatorArm64, tvosSimulatorArm64, watchosSimulatorArm64; Android device tests and `validateAndroidNativeArm64Runtime`: 56 passed), and `swiftExportSmokeTest` (`KmpyPyjwtExportTests`: 1 test in 1 suite passed). `validateAndroidNativeX64Runtime`, `validateLinuxArm64Runtime`, `validateLinuxX64Runtime`, and `validateMingwX64Runtime` were skipped via `--allow-unavailable` on this host.

[upstream]: https://github.com/jpadilla/pyjwt/tree/v2.15.1
