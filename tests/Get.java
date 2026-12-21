import java.net.URI;
import java.net.http.*;
import java.nio.file.*;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.*;

/** Asks for `/` by HTTP/2: java Get.java URL ROOT */
class Get {
    public static void main(String[] all) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        try (var in = Files.newInputStream(Path.of(all[1]))) {
            store.setCertificateEntry("root", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        var context = SSLContext.getInstance("TLS");
        context.init(null, trust.getTrustManagers(), null);
        var client = HttpClient.newBuilder().sslContext(context).version(HttpClient.Version.HTTP_2).build();
        var answer = client.send(HttpRequest.newBuilder(URI.create(all[0])).build(), HttpResponse.BodyHandlers.ofString());
        System.out.print(answer.version() + " " + answer.sslSession().get().getProtocol() + " " + answer.body());
    }
}
