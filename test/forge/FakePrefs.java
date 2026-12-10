package forge;

import burp.api.montoya.persistence.Preferences;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** In-memory stand-in for Burp's project preferences. */
final class FakePrefs implements Preferences {

    private final Map<String, Object> values = new HashMap<>();

    private Set<String> keysOf(Class<?> type) {
        return values.entrySet().stream()
                .filter(e -> type.isInstance(e.getValue()))
                .map(Map.Entry::getKey)
                .collect(Collectors.toSet());
    }

    @Override public String getString(String key) {
        return (String) values.get(key);
    }

    @Override public void setString(String key, String value) {
        values.put(key, value);
    }

    @Override public void deleteString(String key) {
        values.remove(key);
    }

    @Override public Set<String> stringKeys() {
        return keysOf(String.class);
    }

    @Override public Boolean getBoolean(String key) {
        return (Boolean) values.get(key);
    }

    @Override public void setBoolean(String key, boolean value) {
        values.put(key, value);
    }

    @Override public void deleteBoolean(String key) {
        values.remove(key);
    }

    @Override public Set<String> booleanKeys() {
        return keysOf(Boolean.class);
    }

    @Override public Byte getByte(String key) {
        return (Byte) values.get(key);
    }

    @Override public void setByte(String key, byte value) {
        values.put(key, value);
    }

    @Override public void deleteByte(String key) {
        values.remove(key);
    }

    @Override public Set<String> byteKeys() {
        return keysOf(Byte.class);
    }

    @Override public Short getShort(String key) {
        return (Short) values.get(key);
    }

    @Override public void setShort(String key, short value) {
        values.put(key, value);
    }

    @Override public void deleteShort(String key) {
        values.remove(key);
    }

    @Override public Set<String> shortKeys() {
        return keysOf(Short.class);
    }

    @Override public Integer getInteger(String key) {
        return (Integer) values.get(key);
    }

    @Override public void setInteger(String key, int value) {
        values.put(key, value);
    }

    @Override public void deleteInteger(String key) {
        values.remove(key);
    }

    @Override public Set<String> integerKeys() {
        return keysOf(Integer.class);
    }

    @Override public Long getLong(String key) {
        return (Long) values.get(key);
    }

    @Override public void setLong(String key, long value) {
        values.put(key, value);
    }

    @Override public void deleteLong(String key) {
        values.remove(key);
    }

    @Override public Set<String> longKeys() {
        return keysOf(Long.class);
    }
}
