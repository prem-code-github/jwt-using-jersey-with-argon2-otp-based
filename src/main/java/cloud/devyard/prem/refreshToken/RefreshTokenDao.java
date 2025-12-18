package cloud.devyard.prem.refreshToken;

import jakarta.ejb.Stateless;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.PersistenceContext;

@Stateless
public class RefreshTokenDao {
    @PersistenceContext(unitName = "authPU")
    private EntityManager em;

    public RefreshTokenEntity create(RefreshTokenEntity t) {
        em.persist(t);
        return t;
    }

    public RefreshTokenEntity findByTokenId(String tokenId) {
        try {
            return em.createQuery("SELECT r FROM RefreshTokenEntity r WHERE r.tokenId = :tid", RefreshTokenEntity.class)
                     .setParameter("tid", tokenId)
                     .getSingleResult();
        } catch (NoResultException e) {
            return null;
        }
    }

    public RefreshTokenEntity update(RefreshTokenEntity t) {
        return em.merge(t);
    }

    public void delete(RefreshTokenEntity t) {
        RefreshTokenEntity managed = em.find(RefreshTokenEntity.class, t.getId());
        if (managed != null) em.remove(managed);
    }
}
