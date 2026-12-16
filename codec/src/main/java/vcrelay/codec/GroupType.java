package vcrelay.codec;

public enum GroupType {
    NORMAL(0),
    OPEN(1),
    ISOLATED(2);

    public final short id;

    GroupType(int id) {
        this.id = (short) id;
    }

    public static GroupType fromId(short id) {
        return switch (id) {
            case 1 -> OPEN;
            case 2 -> ISOLATED;
            default -> NORMAL;
        };
    }
}
