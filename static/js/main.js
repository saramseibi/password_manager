// Main JavaScript for Password Manager
document.addEventListener('DOMContentLoaded', function() {
    // Initialize tooltips
    initializeTooltips();
    
    // Initialize copy functionality
    initializeCopyButtons();
    
    // Initialize auto-hide alerts
    initializeAlerts();
    
    // Initialize form validations
    initializeFormValidations();
    
    // Initialize password generator
    initializePasswordGenerator();
});

// Initialize Bootstrap tooltips
function initializeTooltips() {
    const tooltipTriggerList = [].slice.call(document.querySelectorAll('[title]'));
    const tooltipList = tooltipTriggerList.map(function (tooltipTriggerEl) {
        return new bootstrap.Tooltip(tooltipTriggerEl);
    });
}

// Initialize copy to clipboard functionality
function initializeCopyButtons() {
    document.addEventListener('click', function(e) {
        if (e.target.closest('.copy-btn')) {
            const btn = e.target.closest('.copy-btn');
            const password = btn.getAttribute('data-password');
            
            copyToClipboard(password, btn);
        }
    });
}

// Copy text to clipboard with visual feedback
function copyToClipboard(text, button) {
    navigator.clipboard.writeText(text).then(function() {
        // Show success feedback
        const originalContent = button.innerHTML;
        button.innerHTML = '<i class="fas fa-check text-success"></i>';
        button.classList.add('btn-success');
        button.classList.remove('btn-outline-secondary');
        
        // Show tooltip
        const tooltip = new bootstrap.Tooltip(button, {
            title: 'Copié!',
            trigger: 'manual'
        });
        tooltip.show();
        
        setTimeout(function() {
            button.innerHTML = originalContent;
            button.classList.remove('btn-success');
            button.classList.add('btn-outline-secondary');
            tooltip.hide();
        }, 2000);
    }).catch(function(err) {
        console.error('Erreur lors de la copie:', err);
        showAlert('Erreur lors de la copie du mot de passe', 'danger');
    });
}

// Initialize auto-hide alerts
function initializeAlerts() {
    const alerts = document.querySelectorAll('.alert:not(.alert-permanent)');
    alerts.forEach(function(alert) {
        setTimeout(function() {
            const bsAlert = new bootstrap.Alert(alert);
            bsAlert.close();
        }, 5000);
    });
}

// Show dynamic alert
function showAlert(message, type = 'info') {
    const alertsContainer = document.querySelector('.container');
    if (!alertsContainer) return;
    
    const alertDiv = document.createElement('div');
    alertDiv.className = `alert alert-${type} alert-dismissible fade show mt-3`;
    alertDiv.innerHTML = `
        ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    
    // Insert at the beginning of container
    alertsContainer.insertBefore(alertDiv, alertsContainer.firstChild);
    
    // Auto-hide after 5 seconds
    setTimeout(() => {
        const bsAlert = new bootstrap.Alert(alertDiv);
        bsAlert.close();
    }, 5000);
}

// Initialize form validations
function initializeFormValidations() {
    const forms = document.querySelectorAll('form[data-validate]');
    forms.forEach(function(form) {
        form.addEventListener('submit', function(e) {
            if (!validateForm(form)) {
                e.preventDefault();
                e.stopPropagation();
            }
        });
    });
}

// Form validation function
function validateForm(form) {
    const inputs = form.querySelectorAll('input[required], textarea[required]');
    let isValid = true;
    
    inputs.forEach(function(input) {
        if (!input.value.trim()) {
            showFieldError(input, 'Ce champ est obligatoire');
            isValid = false;
        } else {
            clearFieldError(input);
        }
    });
    
    return isValid;
}

// Show field error
function showFieldError(field, message) {
    field.classList.add('is-invalid');
    
    let errorDiv = field.parentNode.querySelector('.invalid-feedback');
    if (!errorDiv) {
        errorDiv = document.createElement('div');
        errorDiv.className = 'invalid-feedback';
        field.parentNode.appendChild(errorDiv);
    }
    errorDiv.textContent = message;
}

// Clear field error
function clearFieldError(field) {
    field.classList.remove('is-invalid');
    const errorDiv = field.parentNode.querySelector('.invalid-feedback');
    if (errorDiv) {
        errorDiv.remove();
    }
}

// Initialize password generator
function initializePasswordGenerator() {
    // This function is called when password generator is used
    // Implementation is in the specific template files
}

// Password strength calculator
function calculatePasswordStrength(password) {
    let strength = 0;
    let feedback = [];
    
    // Length check
    if (password.length >= 8) {
        strength += 25;
    } else {
        feedback.push('Utilisez au moins 8 caractères');
    }
    
    // Lowercase letters
    if (/[a-z]/.test(password)) {
        strength += 25;
    } else {
        feedback.push('Ajoutez des lettres minuscules');
    }
    
    // Uppercase letters
    if (/[A-Z]/.test(password)) {
        strength += 25;
    } else {
        feedback.push('Ajoutez des lettres majuscules');
    }
    
    // Numbers
    if (/[0-9]/.test(password)) {
        strength += 12.5;
    } else {
        feedback.push('Ajoutez des chiffres');
    }
    
    // Special characters
    if (/[^A-Za-z0-9]/.test(password)) {
        strength += 12.5;
    } else {
        feedback.push('Ajoutez des caractères spéciaux');
    }
    
    return {
        strength: Math.min(strength, 100),
        feedback: feedback,
        level: getStrengthLevel(strength)
    };
}

// Get strength level
function getStrengthLevel(strength) {
    if (strength >= 75) return { text: 'Fort', class: 'success' };
    if (strength >= 50) return { text: 'Moyen', class: 'warning' };
    if (strength >= 25) return { text: 'Faible', class: 'danger' };
    return { text: 'Très faible', class: 'danger' };
}

// Debounce function for performance
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

// Search functionality for password table
function initializeSearch() {
    const searchInput = document.getElementById('searchInput');
    if (searchInput) {
        const debouncedSearch = debounce(performSearch, 300);
        searchInput.addEventListener('input', debouncedSearch);
    }
}

// Perform search
function performSearch() {
    const searchInput = document.getElementById('searchInput');
    const searchTerm = searchInput.value.toLowerCase();
    const rows = document.querySelectorAll('.password-row');
    
    rows.forEach(row => {
        const site = row.getAttribute('data-site') || '';
        const username = row.getAttribute('data-username') || '';
        
        if (site.includes(searchTerm) || username.includes(searchTerm)) {
            row.style.display = '';
        } else {
            row.style.display = 'none';
        }
    });
    
    // Update results count
    const visibleRows = document.querySelectorAll('.password-row[style=""]').length;
    updateSearchResults(visibleRows);
}

// Update search results count
function updateSearchResults(count) {
    let resultsDiv = document.getElementById('searchResults');
    if (!resultsDiv) {
        resultsDiv = document.createElement('div');
        resultsDiv.id = 'searchResults';
        resultsDiv.className = 'text-muted small mt-2';
        document.getElementById('searchInput').parentNode.appendChild(resultsDiv);
    }
    
    if (count === 0) {
        resultsDiv.textContent = 'Aucun résultat trouvé';
        resultsDiv.className = 'text-danger small mt-2';
    } else {
        resultsDiv.textContent = `${count} résultat(s) trouvé(s)`;
        resultsDiv.className = 'text-success small mt-2';
    }
}

// Loading state management
function setLoadingState(element, loading = true) {
    if (loading) {
        element.classList.add('loading');
        element.disabled = true;
    } else {
        element.classList.remove('loading');
        element.disabled = false;
    }
}

// Initialize everything when DOM is loaded
document.addEventListener('DOMContentLoaded', function() {
    initializeSearch();
    
    // Add smooth scrolling to all links
    document.querySelectorAll('a[href^="#"]').forEach(anchor => {
        anchor.addEventListener('click', function (e) {
            e.preventDefault();
            const target = document.querySelector(this.getAttribute('href'));
            if (target) {
                target.scrollIntoView({
                    behavior: 'smooth'
                });
            }
        });
    });
    
    // Initialize all components
    initializeTooltips();
    initializeCopyButtons();
    initializeAlerts();
    initializeFormValidations();
});

// Export functions for use in other scripts
window.PasswordManager = {
    showAlert,
    calculatePasswordStrength,
    copyToClipboard,
    setLoadingState
};
//here
document.addEventListener('click', function(e) {
  // Cherche le bouton analyze le plus proche (corrige sélecteur)
  const btn = e.target.closest('.analyze-btn');
  if (!btn) return;

  // Debug : vérifier que l'événement est bien capté
  console.log('Analyse bouton cliqué', btn);

  const passwordId = btn.getAttribute('data-id');
  if (!passwordId) {
    console.error('analyze-btn sans data-id');
    return;
  }

  // Afficher quelque chose immédiatement (optionnel)
  btn.disabled = true;

  // Modal
  const modalEl = document.getElementById('analyzePasswordModal');
  const modalBody = document.getElementById('analyzePasswordModalBody');
  if (!modalEl || !modalBody) {
    console.error('Modal ou modalBody introuvable');
    btn.disabled = false;
    return;
  }

  // Contenu de chargement
  modalBody.innerHTML = `
    <div class="text-center">
      <div class="spinner-border text-primary" role="status"></div>
      <p class="mt-2">Analyse en cours...</p>
    </div>
  `;
  const modal = new bootstrap.Modal(modalEl);
  modal.show();

  // Appel au serveur
  fetch(`/analyze_password/${passwordId}`)
    .then(response => {
      console.log('Analyse response status:', response.status);
      if (!response.ok) throw new Error('Erreur réseau: ' + response.status);
      return response.json();
    })
    .then(data => {
      console.log('Analyse data:', data);
      // construire l'affichage (simplifié)
      modalBody.innerHTML = `
        <div class="text-center mb-3">
          <h3>${data.score}/100</h3>
          <span class="badge bg-${data.class}">${data.label}</span>
        </div>
        <div class="row">
          <div class="col-md-6">
            <h6>Critères</h6>
            <ul>
              <li>Longueur: ${data.details.length}</li>
              <li>Minuscules: ${data.details.has_lower}</li>
              <li>Majuscules: ${data.details.has_upper}</li>
              <li>Chiffres: ${data.details.has_digits}</li>
              <li>Symboles: ${data.details.has_symbols}</li>
            </ul>
          </div>
          <div class="col-md-6">
            <h6>Recommandations</h6>
            ${data.recommendations && data.recommendations.length ? '<ul>' + data.recommendations.map(r => `<li>${r}</li>`).join('') + '</ul>' : '<p>Aucune</p>'}
            <hr>
            <button id="suggestBtn" class="btn btn-outline-primary btn-sm">Générer une suggestion</button>
            <div id="suggestionResult" style="display:none;" class="mt-2">
              <div class="input-group">
                <input id="suggestedPassword" class="form-control" readonly>
                <button id="copySuggestion" class="btn btn-success">Copier</button>
              </div>
            </div>
          </div>
        </div>
      `;

      // suggestion button handler
      const suggestBtn = document.getElementById('suggestBtn');
      suggestBtn.addEventListener('click', function() {
        suggestBtn.disabled = true;
        suggestBtn.innerText = 'Génération...';
        fetch(`/suggest_password/${passwordId}`)
          .then(r => r.json())
          .then(s => {
            document.getElementById('suggestedPassword').value = s.suggestion;
            document.getElementById('suggestionResult').style.display = 'block';
            suggestBtn.innerText = 'Suggestion générée';
            suggestBtn.disabled = false;
            document.getElementById('copySuggestion').addEventListener('click', function() {
              navigator.clipboard.writeText(s.suggestion).then(()=> alert('Copié'));
            });
          })
          .catch(err => {
            console.error('Erreur suggestion', err);
            alert('Erreur génération suggestion');
            suggestBtn.disabled = false;
            suggestBtn.innerText = 'Générer une suggestion';
          });
      });

    })
    .catch(err => {
      console.error('Analyse failed', err);
      modalBody.innerHTML = `<div class="alert alert-danger">Erreur lors de l'analyse : ${err.message}</div>`;
    })
    .finally(() => {
      btn.disabled = false;
    });
});
