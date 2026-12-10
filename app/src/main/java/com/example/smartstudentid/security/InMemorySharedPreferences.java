package com.example.smartstudentid.security;

import android.content.SharedPreferences;

import androidx.annotation.Nullable;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Preferences kept only in memory, used when the encrypted store cannot be opened.
 * Nothing reaches the disk, so the session ends when the app process ends.
 */
public final class InMemorySharedPreferences implements SharedPreferences {

    private final Map<String, Object> values = new HashMap<>();
    private final CopyOnWriteArrayList<OnSharedPreferenceChangeListener> listeners = new CopyOnWriteArrayList<>();

    @Override
    public synchronized Map<String, ?> getAll() {
        return new HashMap<>(values);
    }

    @Nullable
    @Override
    public synchronized String getString(String key, @Nullable String defValue) {
        Object v = values.get(key);
        return v instanceof String ? (String) v : defValue;
    }

    @SuppressWarnings("unchecked")
    @Nullable
    @Override
    public synchronized Set<String> getStringSet(String key, @Nullable Set<String> defValues) {
        Object v = values.get(key);
        return v instanceof Set ? new HashSet<>((Set<String>) v) : defValues;
    }

    @Override
    public synchronized int getInt(String key, int defValue) {
        Object v = values.get(key);
        return v instanceof Integer ? (Integer) v : defValue;
    }

    @Override
    public synchronized long getLong(String key, long defValue) {
        Object v = values.get(key);
        return v instanceof Long ? (Long) v : defValue;
    }

    @Override
    public synchronized float getFloat(String key, float defValue) {
        Object v = values.get(key);
        return v instanceof Float ? (Float) v : defValue;
    }

    @Override
    public synchronized boolean getBoolean(String key, boolean defValue) {
        Object v = values.get(key);
        return v instanceof Boolean ? (Boolean) v : defValue;
    }

    @Override
    public synchronized boolean contains(String key) {
        return values.containsKey(key);
    }

    @Override
    public Editor edit() {
        return new MemoryEditor();
    }

    @Override
    public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        listeners.addIfAbsent(listener);
    }

    @Override
    public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) {
        listeners.remove(listener);
    }

    private final class MemoryEditor implements Editor {
        private final Map<String, Object> pending = new HashMap<>();
        private final Set<String> removed = new HashSet<>();
        private boolean clear;

        private Editor put(String key, Object value) {
            synchronized (this) {
                if (value == null) {
                    removed.add(key);
                    pending.remove(key);
                } else {
                    pending.put(key, value);
                    removed.remove(key);
                }
            }
            return this;
        }

        @Override public Editor putString(String key, @Nullable String value) { return put(key, value); }
        @Override public Editor putStringSet(String key, @Nullable Set<String> values) {
            return put(key, values != null ? new HashSet<>(values) : null);
        }
        @Override public Editor putInt(String key, int value) { return put(key, value); }
        @Override public Editor putLong(String key, long value) { return put(key, value); }
        @Override public Editor putFloat(String key, float value) { return put(key, value); }
        @Override public Editor putBoolean(String key, boolean value) { return put(key, value); }
        @Override public synchronized Editor remove(String key) { removed.add(key); pending.remove(key); return this; }
        @Override public synchronized Editor clear() { clear = true; return this; }

        @Override
        public boolean commit() {
            Set<String> changed = new HashSet<>();
            synchronized (InMemorySharedPreferences.this) {
                synchronized (this) {
                    if (clear) {
                        changed.addAll(values.keySet());
                        values.clear();
                    }
                    for (String key : removed) {
                        if (values.remove(key) != null) changed.add(key);
                    }
                    values.putAll(pending);
                    changed.addAll(pending.keySet());
                }
            }
            for (String key : changed) {
                for (OnSharedPreferenceChangeListener l : listeners) {
                    l.onSharedPreferenceChanged(InMemorySharedPreferences.this, key);
                }
            }
            return true;
        }

        @Override
        public void apply() {
            commit();
        }
    }
}
