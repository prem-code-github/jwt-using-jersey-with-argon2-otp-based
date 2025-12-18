package cloud.devyard.config;

import jakarta.ejb.Stateless;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.PersistenceContext;

@Stateless
public class SystemConfigDao {

    @PersistenceContext(unitName = "authPU")
    private EntityManager em;

    public String get(String key) {
        try {
            return em.createQuery(
                    "SELECT c.value FROM SystemConfigEntity c WHERE c.key = :k",
                    String.class
            ).setParameter("k", key)
             .getSingleResult();
        } catch (NoResultException e) {
            return null;
        }
    }
}
