//tag::clazz[]
import { FileNotFoundException, IOException, InputStreamReader } from "java:java.io";
import { Files, NoSuchFileException, Paths } from "java:java.nio.file";
import { KeyPair, Security } from "java:java.security";
import { BouncyCastleProvider } from "java:org.bouncycastle.jce.provider";
import { PEMException, PEMKeyPair, PEMParser } from "java:org.bouncycastle.openssl";
import { JcaPEMKeyConverter } from "java:org.bouncycastle.openssl.jcajce";
import { Logger } from "micronaut";

const LOG = new Logger("io.micronaut.security.docs.jwtencryption.KeyPairProvider");

/**
 * @param pemPath Full path to PEM file.
 * @returns the key pair of the PEM file, or null if it cannot be read.
 */
export function keyPair(pemPath: string): KeyPair | null {
    // Load BouncyCastle as JCA provider
    Security.addProvider(new BouncyCastleProvider());

    // Parse the EC key pair
    let pemParser: PEMParser | null = null;
    try {
        pemParser = new PEMParser(new InputStreamReader(Files.newInputStream(Paths.get(pemPath))));
        const pemKeyPair = pemParser.readObject() as PEMKeyPair;

        // Convert to Java (JCA) format
        const converter = new JcaPEMKeyConverter();
        return converter.getKeyPair(pemKeyPair);

    } catch (e) {
        if (e instanceof FileNotFoundException || e instanceof NoSuchFileException) {
            LOG.warn("file not found: " + pemPath);
        } else if (e instanceof PEMException) {
            LOG.warn("PEMException " + e.getMessage());
        } else if (e instanceof IOException) {
            LOG.warn("IOException " + e.getMessage());
        } else {
            throw e;
        }
    } finally {
        pemParser?.close();
    }
    return null;
}
//end::clazz[]
