package com.fitproject.users.service;

import com.fitproject.users.dto.*;
import com.fitproject.users.model.User;
import com.fitproject.users.model.UserRole;
import com.fitproject.users.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.stream.Collectors;

/**
 * Servicio de negocio para la gestión de usuarios y autenticación en MS-Users.
 *
 * <p>Centraliza las operaciones CRUD sobre {@link com.fitproject.users.model.User}
 * e implementa la autenticación mediante comparación de hash BCrypt. Ninguna
 * contraseña se almacena en texto plano; se usa {@link PasswordEncoder} en
 * cada operación de escritura y verificación.</p>
 *
 * @see com.fitproject.users.controller.UserController
 * @see com.fitproject.users.repository.UserRepository
 */
@Service
@RequiredArgsConstructor
public class UserService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    /**
     * Autentica a un usuario verificando email, estado activo y contraseña BCrypt.
     *
     * @param email    correo electrónico del usuario
     * @param password contraseña en texto plano a verificar
     * @return {@link AuthResponse} con los datos del usuario autenticado
     * @throws IllegalArgumentException si las credenciales son inválidas o el usuario está inactivo
     */
    public AuthResponse authenticate(String email, String password) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("Credenciales inválidas"));
        if (!user.getActive()) throw new IllegalArgumentException("Usuario inactivo");
        if (!passwordEncoder.matches(password, user.getPasswordHash()))
            throw new IllegalArgumentException("Credenciales inválidas");
        return AuthResponse.builder()
                .userId(user.getUserId())
                .email(user.getEmail())
                .fullName(user.getFullName())
                .role(user.getRole().name())
                .active(user.getActive())
                .build();
    }

    /**
     * Retorna todos los usuarios registrados en el sistema.
     *
     * @return lista completa de usuarios como DTOs
     */
    public List<UserDTO> getAllUsers() {
        return userRepository.findAll().stream().map(this::toDTO).collect(Collectors.toList());
    }

    /**
     * Retorna todos los usuarios con rol {@code TRABAJADOR}.
     *
     * @return lista de trabajadores como DTOs
     */
    public List<UserDTO> getWorkers() {
        return userRepository.findAll().stream()
                .filter(u -> UserRole.TRABAJADOR.equals(u.getRole()))
                .map(this::toDTO).collect(Collectors.toList());
    }

    /**
     * Busca un usuario por su identificador UUID.
     *
     * @param userId identificador UUID del usuario
     * @return DTO del usuario encontrado
     * @throws IllegalArgumentException si el usuario no existe
     */
    public UserDTO getUserById(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado: " + userId));
        return toDTO(user);
    }

    /**
     * Crea un nuevo usuario con contraseña hasheada mediante BCrypt.
     *
     * @param req datos del nuevo usuario: email, password, fullName, role, specialty
     * @return DTO del usuario creado con su UUID asignado
     * @throws IllegalArgumentException si el email ya está registrado
     */
    public UserDTO createUser(CreateUserRequest req) {
        if (userRepository.existsByEmail(req.getEmail()))
            throw new IllegalArgumentException("El email ya está registrado: " + req.getEmail());
        UserRole role = UserRole.valueOf(req.getRole().toUpperCase());
        User user = User.builder()
                .email(req.getEmail())
                .passwordHash(passwordEncoder.encode(req.getPassword()))
                .fullName(req.getFullName())
                .role(role)
                .specialty(req.getSpecialty())
                .active(true)
                .build();
        return toDTO(userRepository.save(user));
    }

    /**
     * Valida las credenciales de un usuario sin retornar datos sensibles.
     * Usado por los BFFs para validar contraseñas antes de operaciones críticas.
     *
     * @param email    correo electrónico del usuario
     * @param password contraseña en texto plano a verificar
     * @throws IllegalArgumentException si el usuario no existe, está inactivo o la contraseña es incorrecta
     */
    public void validatePassword(String email, String password) {
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado"));
        if (!user.getActive()) throw new IllegalArgumentException("Usuario inactivo");
        if (!passwordEncoder.matches(password, user.getPasswordHash()))
            throw new IllegalArgumentException("Contraseña incorrecta");
    }

    /**
     * Actualiza el rol de un usuario existente.
     *
     * @param userId identificador UUID del usuario
     * @param role   nuevo rol en texto (se convierte a mayúsculas y valida contra {@link com.fitproject.users.model.UserRole})
     * @return DTO del usuario con el rol actualizado
     * @throws IllegalArgumentException si el usuario no existe o el rol no es válido
     */
    public UserDTO updateUserRole(String userId, String role) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado: " + userId));
        user.setRole(UserRole.valueOf(role.toUpperCase()));
        return toDTO(userRepository.save(user));
    }

    /**
     * Alterna el estado activo/inactivo de un usuario (soft enable/disable).
     *
     * @param userId identificador UUID del usuario
     * @return DTO del usuario con el nuevo estado {@code active}
     * @throws IllegalArgumentException si el usuario no existe
     */
    public UserDTO toggleUserActive(String userId) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> new IllegalArgumentException("Usuario no encontrado: " + userId));
        user.setActive(!user.getActive());
        return toDTO(userRepository.save(user));
    }

    private UserDTO toDTO(User user) {
        return UserDTO.builder()
                .userId(user.getUserId())
                .email(user.getEmail())
                .fullName(user.getFullName())
                .role(user.getRole().name())
                .specialty(user.getSpecialty())
                .active(user.getActive())
                .createdAt(user.getCreatedAt())
                .build();
    }
}
