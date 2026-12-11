// Fixture for the gdp-wired adapter (issue #16): a counter that never passes its cap.
public class Counter {
    private final int cap;
    private int used;

    public Counter(int cap) {
        this.cap = Math.max(cap, 0);
        this.used = 0;
    }

    // gdp: law a counted add raises used by its amount: result implies used == old(used) + amount
    // gdp: law used never passes the cap: used <= cap
    public boolean add(int amount) {
        if (amount <= 0 || used + amount > cap) {
            return false;
        }
        used += amount;
        return true;
    }
}
