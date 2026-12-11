// Fixture for Seal's REST workflow evidence (issue #17): a small order API on the JDK's own HTTP server.
// Order: NEW -> PAID -> SHIPPED | REFUNDED. Customers create and pay, the warehouse ships, support refunds.
// Run with -Dorders.bug=refund-after-ship for the deliberately buggy refund handler.
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class OrderApi {
    static final class Order {
        String state = "NEW";
        int refunds = 0;
    }

    static final Map<Integer, Order> orders = new HashMap<>();
    static int next = 1;
    static final boolean BUGGY = "refund-after-ship".equals(System.getProperty("orders.bug"));

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", OrderApi::handle);
        server.start();
        System.out.println("PORT " + server.getAddress().getPort());
        System.out.flush();
    }

    static synchronized void handle(HttpExchange ex) throws IOException {
        String method = ex.getRequestMethod();
        String[] parts = ex.getRequestURI().getPath().replaceAll("^/+|/+$", "").split("/");
        String rolesHeader = ex.getRequestHeaders().getFirst("X-Roles");
        List<String> roles = rolesHeader == null || rolesHeader.isEmpty() ? List.of() : Arrays.asList(rolesHeader.split(","));
        try {
            if (method.equals("POST") && parts.length == 1 && parts[0].equals("reset")) {
                orders.clear();
                next = 1;
                send(ex, 204, "");
            } else if (method.equals("POST") && parts.length == 1 && parts[0].equals("orders")) {
                if (!roles.contains("customer")) { send(ex, 403, "{\"error\":\"forbidden\"}"); return; }
                int id = next++;
                orders.put(id, new Order());
                send(ex, 201, "{\"id\":" + id + ",\"state\":\"NEW\"}");
            } else if (parts.length >= 2 && parts[0].equals("orders")) {
                Order o = orders.get(Integer.parseInt(parts[1]));
                if (o == null) { send(ex, 404, "{\"error\":\"no such order\"}"); return; }
                if (method.equals("GET") && parts.length == 2) { send(ex, 200, view(o)); return; }
                if (!method.equals("POST") || parts.length != 3) { send(ex, 405, "{\"error\":\"method\"}"); return; }
                switch (parts[2]) {
                    case "pay" -> move(ex, o, roles, "customer", o.state.equals("NEW"), "PAID");
                    case "ship" -> move(ex, o, roles, "warehouse", o.state.equals("PAID"), "SHIPPED");
                    case "refund" -> {
                        boolean allowed = o.state.equals("PAID") || (BUGGY && o.state.equals("SHIPPED"));
                        if (move(ex, o, roles, "support", allowed, "REFUNDED")) o.refunds++;
                    }
                    default -> send(ex, 404, "{\"error\":\"no such operation\"}");
                }
            } else {
                send(ex, 404, "{\"error\":\"not found\"}");
            }
        } catch (NumberFormatException e) {
            send(ex, 400, "{\"error\":\"bad id\"}");
        }
    }

    static boolean move(HttpExchange ex, Order o, List<String> roles, String role, boolean allowed, String to) throws IOException {
        if (!roles.contains(role)) { send(ex, 403, "{\"error\":\"forbidden\"}"); return false; }
        if (!allowed) { send(ex, 409, "{\"error\":\"not allowed from " + o.state + "\"}"); return false; }
        o.state = to;
        send(ex, 200, view(o));
        return true;
    }

    static String view(Order o) {
        return "{\"state\":\"" + o.state + "\",\"refunds\":" + o.refunds + "}";
    }

    static void send(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json");
        ex.sendResponseHeaders(status, status == 204 ? -1 : bytes.length);
        if (status != 204) try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
        ex.close();
    }
}
