package cloud.devyard.user;

import jakarta.ejb.Stateless;
import jakarta.persistence.EntityManager;
import jakarta.persistence.NoResultException;
import jakarta.persistence.PersistenceContext;

@Stateless
public class UserDao {
    @PersistenceContext(unitName = "authPU")
    private EntityManager em;

    public UserEntity create(UserEntity u) {
        em.persist(u);
        return u;
    }

    public UserEntity findByEmail(String email) {
        try {
            return em.createQuery("SELECT u FROM UserEntity u WHERE u.email = :e", UserEntity.class)
                     .setParameter("e", email.toLowerCase()).getSingleResult();
        } catch (NoResultException ex) {
            return null;
        }
    }

    public UserEntity findById(Long id) {
        return em.find(UserEntity.class, id);
    }

    public UserEntity update(UserEntity u) {
        return em.merge(u);
    }
}
