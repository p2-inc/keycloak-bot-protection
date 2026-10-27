package io.phasetwo.keycloak.botprotection.config;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayDeque;
import java.util.Deque;

/**
 * Calls Keycloak's admin permission checks without compiling against the evaluator type.
 *
 * <p>KC 26.3: {@code AdminPermissionEvaluator} moved from {@code
 * org.keycloak.services.resources.admin.permissions} to {@code ...admin.fgap}, so no single jar can
 * reference it and run on both 26.0–26.2 and 26.3+. Both versions expose {@code
 * realm().requireViewRealm()} and {@code realm().requireManageRealm()} on public interfaces, so we
 * call those reflectively. Revisit when support for Keycloak older than 26.3 is dropped.
 */
public final class AdminAccess {

  private final Object realmEvaluator;

  private AdminAccess(Object realmEvaluator) {
    this.realmEvaluator = realmEvaluator;
  }

  /**
   * Wraps the evaluator Keycloak passes to an admin realm resource.
   *
   * @param adminPermissionEvaluator Keycloak's {@code AdminPermissionEvaluator}
   * @return the wrapper
   */
  public static AdminAccess of(Object adminPermissionEvaluator) {
    return new AdminAccess(invoke(adminPermissionEvaluator, "realm"));
  }

  /** Throws (403) unless the caller may view the realm. */
  public void requireViewRealm() {
    invoke(realmEvaluator, "requireViewRealm");
  }

  /** Throws (403) unless the caller may manage the realm. */
  public void requireManageRealm() {
    invoke(realmEvaluator, "requireManageRealm");
  }

  private static Object invoke(Object target, String name) {
    Method method = interfaceMethod(target.getClass(), name);
    try {
      return method.invoke(target);
    } catch (InvocationTargetException e) {
      if (e.getCause() instanceof RuntimeException re) throw re;
      throw new IllegalStateException(e.getCause());
    } catch (IllegalAccessException e) {
      throw new IllegalStateException("Cannot call " + name + " on " + target.getClass(), e);
    }
  }

  /**
   * Finds a no-argument method on a public interface of the class. Implementations may be
   * non-public, so the method must be invoked through the interface declaration.
   */
  static Method interfaceMethod(Class<?> type, String name) {
    Deque<Class<?>> queue = new ArrayDeque<>();
    for (Class<?> c = type; c != null; c = c.getSuperclass()) {
      for (Class<?> i : c.getInterfaces()) queue.add(i);
    }
    while (!queue.isEmpty()) {
      Class<?> i = queue.poll();
      try {
        return i.getMethod(name);
      } catch (NoSuchMethodException e) {
        for (Class<?> parent : i.getInterfaces()) queue.add(parent);
      }
    }
    throw new IllegalStateException(
        "No public interface of " + type.getName() + " declares " + name + "()");
  }
}
